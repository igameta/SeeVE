import os
import sys
import json
import urllib.parse
import contextlib
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
import sqlite3

# Ensure project root is on sys.path
_project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _project_root not in sys.path:
    sys.path.insert(0, _project_root)

from src.main import init_db, fetch_and_cache_cve
from src.exploitdb_mgr import ExploitDBManager, parse_files_exploits
from src.api.llm_client import LLMClient
from src.core.vector_search import vector_search
from src.core.reranker import rerank

# Default paths
DB_PATH = "data/cache/nvd.db"
CWE_GRAPH_PATH = "data/cwe/cwe_graph.json"

# Initialize ExploitDBManager on startup (skip git sync to keep startup fast, just parse local CSV)
print("[*] Initializing ExploitDB Manager (skipping git sync for speed)...")
mgr = ExploitDBManager()
try:
    mgr.cve_map = parse_files_exploits(mgr.csv_path)
    print(f"[+] Loaded local CSV. Mapped {len(mgr.cve_map)} CVEs.")
except Exception as e:
    print(f"[!] Warning: Could not load local ExploitDB CSV: {e}")

class PipelineAPIHandler(BaseHTTPRequestHandler):
    def _send_cors_headers(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")

    def do_OPTIONS(self):
        self.send_response(204)
        self._send_cors_headers()
        self.end_headers()

    def do_GET(self):
        parsed_url = urllib.parse.urlparse(self.path)
        if parsed_url.path != "/api/evaluate":
            # Host frontend files
            file_path = parsed_url.path
            if file_path == "/":
                file_path = "/index.html"
                
            safe_path = os.path.normpath(file_path.lstrip("/"))
            if safe_path.startswith("..") or os.path.isabs(safe_path):
                self.send_response(400)
                self._send_cors_headers()
                self.end_headers()
                self.wfile.write(b"Bad Request")
                return

            full_path = os.path.join("frontend", safe_path)
            if os.path.exists(full_path) and os.path.isfile(full_path):
                _, ext = os.path.splitext(full_path)
                mime_types = {
                    ".html": "text/html",
                    ".css": "text/css",
                    ".js": "application/javascript",
                    ".png": "image/png",
                    ".jpg": "image/jpeg",
                    ".jpeg": "image/jpeg",
                    ".gif": "image/gif",
                    ".svg": "image/svg+xml",
                    ".ico": "image/x-icon",
                    ".json": "application/json"
                }
                content_type = mime_types.get(ext.lower(), "application/octet-stream")
                try:
                    with open(full_path, "rb") as f:
                        content = f.read()
                    self.send_response(200)
                    self.send_header("Content-Type", content_type)
                    self._send_cors_headers()
                    self.end_headers()
                    self.wfile.write(content)
                    return
                except Exception as e:
                    self.send_response(500)
                    self._send_cors_headers()
                    self.end_headers()
                    self.wfile.write(f"Error reading file: {e}".encode("utf-8"))
                    return
            
            self.send_response(404)
            self.send_header("Content-Type", "application/json")
            self._send_cors_headers()
            self.end_headers()
            self.wfile.write(json.dumps({"error": "Not Found"}).encode("utf-8"))
            return

        # Parse query params
        params = urllib.parse.parse_qs(parsed_url.query)
        cve_id = params.get("cve", [None])[0]
        product = params.get("product", [None])[0]
        force_reload = params.get("force", ["false"])[0].lower() == "true"

        if not cve_id:
            self.send_response(400)
            self.send_header("Content-Type", "application/json")
            self._send_cors_headers()
            self.end_headers()
            self.wfile.write(json.dumps({"error": "cve query parameter is required"}).encode("utf-8"))
            return

        cve_id = cve_id.upper().strip()
        if cve_id == "PING":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self._send_cors_headers()
            self.end_headers()
            self.wfile.write(json.dumps({"status": "ok"}).encode("utf-8"))
            return

        product_key = (product or "").strip()
        print(f"[*] API Request received to evaluate: {cve_id} (Product: {product_key}, Force Reload: {force_reload})")

        # 0. Check Cache First (if force_reload is False)
        if not force_reload:
            try:
                with contextlib.closing(sqlite3.connect(DB_PATH, timeout=30.0)) as conn:
                    cursor = conn.cursor()
                    cursor.execute(
                        "SELECT cached_response, cached_at FROM evaluation_cache WHERE cve_id = ? AND product = ?", 
                        (cve_id, product_key)
                    )
                    cache_row = cursor.fetchone()
                    if cache_row:
                        cached_response, cached_at_str = cache_row
                        try:
                            from datetime import datetime, timezone
                            cached_at = datetime.strptime(cached_at_str, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
                            now = datetime.now(timezone.utc)
                            age = (now - cached_at).total_seconds()
                            if age <= 86400: # 24 hours TTL
                                print(f"[cache] Cache HIT for {cve_id} (product: '{product_key}') (age: {int(age)}s)")
                                response_data = json.loads(cached_response)
                                self.send_response(200)
                                self.send_header("Content-Type", "application/json")
                                self._send_cors_headers()
                                self.end_headers()
                                self.wfile.write(json.dumps(response_data).encode("utf-8"))
                                return
                            else:
                                print(f"[cache] Cache EXPIRED for {cve_id} (age: {int(age)}s). Re-evaluating...")
                        except Exception as parse_err:
                            print(f"[cache] Warning: Failed parsing cache for {cve_id}: {parse_err}. Treating as cache miss.")
            except Exception as cache_err:
                print(f"[cache] Warning: Database error reading cache: {cache_err}. Proceeding without cache.")

        try:
            # 1. Retrieve Target CVE Details
            target_cve_details = None
            with contextlib.closing(sqlite3.connect(DB_PATH, timeout=30.0)) as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT cve_id, description, published, last_modified FROM cves WHERE cve_id = ?", (cve_id,))
                row = cursor.fetchone()
                
                if row:
                    target_cve_details = {
                        "cve_id": row[0],
                        "description": row[1],
                        "published": row[2],
                        "last_modified": row[3]
                    }
            
            if not target_cve_details:
                target_cve_details = fetch_and_cache_cve(cve_id, DB_PATH)

            if not target_cve_details:
                self.send_response(404)
                self.send_header("Content-Type", "application/json")
                self._send_cors_headers()
                self.end_headers()
                self.wfile.write(json.dumps({"error": f"CVE {cve_id} not found in NVD API"}).encode("utf-8"))
                return

            # 2. Search ExploitDB
            exploits = mgr.search_exploits(
                cve_id=cve_id,
                description=target_cve_details["description"],
                product=product
            )

            exploit_content = ""
            best_exploit = {}
            if exploits:
                best_exploit = exploits[0]
                file_path = best_exploit.get("file")
                if file_path:
                    try:
                        exploit_content = mgr.read_exploit_code(file_path) or ""
                    except Exception:
                        pass
                if not exploit_content:
                    exploit_content = best_exploit.get("description") or best_exploit.get("title") or ""

            # 3. LLM-based Exploitability Evaluation
            evaluation = {}
            if exploit_content:
                try:
                    llm = LLMClient()
                    evaluation = llm.analyze_exploit(exploit_content)
                except Exception as e:
                    print(f"[!] LLM analysis failed: {e}")
                    evaluation = {
                        "attack_surface": f"Error: LLM analysis failed ({e})",
                        "payload_structure": "N/A",
                        "prerequisites": "N/A"
                    }
            else:
                # If no exploit found, evaluate using NVD description
                try:
                    llm = LLMClient()
                    evaluation = llm.analyze_exploit(target_cve_details["description"])
                except Exception as e:
                    print(f"[!] LLM analysis failed on description: {e}")
                    evaluation = {
                        "attack_surface": "No exploit code found. LLM analysis on NVD description failed.",
                        "payload_structure": "N/A",
                        "prerequisites": "N/A"
                    }

            # 4. Recommendation System
            candidates = []
            ranked_candidates = []
            try:
                candidates = vector_search(DB_PATH, target_cve_details["description"], top_n=10)
                ranked_candidates = rerank(
                    candidates=candidates,
                    query_cve_id=cve_id,
                    cwe_graph_path=CWE_GRAPH_PATH,
                    db_path=DB_PATH
                )
            except Exception as e:
                print(f"[!] Recommendation failed: {e}")

            # Prepare recommendations response with description
            rec_results = []
            with contextlib.closing(sqlite3.connect(DB_PATH, timeout=30.0)) as conn:
                cursor = conn.cursor()
                for cand in ranked_candidates[:5]:
                    cand_id = cand["cve_id"]
                    cursor.execute("SELECT description FROM cves WHERE cve_id = ?", (cand_id,))
                    c_desc_row = cursor.fetchone()
                    c_desc = c_desc_row[0] if c_desc_row else ""
                    rec_results.append({
                        "cve_id": cand_id,
                        "similarity_score": cand.get("similarity_score", cand.get("score", 0.0)),
                        "description": c_desc
                    })

            # Assemble response JSON
            response_data = {
                "cve_details": target_cve_details,
                "best_exploit": best_exploit,
                "exploits": exploits[:5],
                "exploit_code": exploit_content,
                "evaluation": evaluation,
                "recommendations": rec_results
            }

            # Save to Cache (parameterized query to avoid SQL Injection)
            try:
                with contextlib.closing(sqlite3.connect(DB_PATH, timeout=30.0)) as conn:
                    cursor = conn.cursor()
                    cursor.execute(
                        "INSERT OR REPLACE INTO evaluation_cache (cve_id, product, cached_response, cached_at) VALUES (?, ?, ?, CURRENT_TIMESTAMP)",
                        (cve_id, product_key, json.dumps(response_data))
                    )
                    conn.commit()
                    print(f"[cache] Cached evaluation results for {cve_id} (product: '{product_key}')")
            except Exception as cache_write_err:
                print(f"[cache] Warning: Failed to cache response for {cve_id}: {cache_write_err}")

            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self._send_cors_headers()
            self.end_headers()
            self.wfile.write(json.dumps(response_data).encode("utf-8"))

        except Exception as e:
            import traceback
            traceback.print_exc()
            self.send_response(500)
            self.send_header("Content-Type", "application/json")
            self._send_cors_headers()
            self.end_headers()
            self.wfile.write(json.dumps({"error": f"Internal Server Error: {str(e)}"}).encode("utf-8"))

def run(port=8000):
    os.makedirs("data/cache", exist_ok=True)
    init_db(DB_PATH)
    
    # Automatically start mock ExploitDB API server on port 8080 (passing shared cve_map)
    try:
        from src.api.exploitdb_server import start_exploitdb_api_server
        start_exploitdb_api_server(8080, cve_map=mgr.cve_map)
    except Exception as e:
        print(f"[!] Warning: Failed to start ExploitDB API server: {e}")

    # Initialize/rebuild Annoy index from DB on startup (safely and memory-efficiently)
    from src.core.vector_search import load_index
    print("[*] Loading / verifying vector search index...")
    load_index(DB_PATH)
    
    server_address = ("", port)
    httpd = ThreadingHTTPServer(server_address, PipelineAPIHandler)
    print(f"[*] API Server running on http://localhost:{port}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Shutting down server...")
        httpd.server_close()

if __name__ == "__main__":
    port = 8000
    if len(sys.argv) > 1:
        try:
            port = int(sys.argv[1])
        except ValueError:
            pass
    run(port)
