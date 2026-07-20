import os
import sys
import argparse
import contextlib
from dotenv import load_dotenv

# Add the root directory to python path if not present
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.api.nvd_client import NVDClient
from src.api.llm_client import LLMClient
from src.exploitdb_mgr import ExploitDBManager, sync_exploitdb_repo
from src.core.vector_search import vector_search
from src.core.reranker import rerank
import sqlite3

def init_db(db_path):
    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA foreign_keys = ON;")
    # Ensure tables exist
    cursor = conn.cursor()
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS cves (
        cve_id TEXT PRIMARY KEY,
        published TEXT,
        last_modified TEXT,
        description TEXT,
        raw_json TEXT
    )""")
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS cve_cwe (
        cve_id TEXT REFERENCES cves(cve_id) ON DELETE CASCADE,
        cwe_id TEXT,
        PRIMARY KEY (cve_id, cwe_id)
    )""")
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS cve_cvss (
        cve_id TEXT REFERENCES cves(cve_id) ON DELETE CASCADE,
        version TEXT,
        vector_string TEXT,
        base_score REAL,
        av TEXT, ac TEXT, pr TEXT, ui TEXT,
        PRIMARY KEY (cve_id, version)
    )""")
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS cve_cpes (
        cve_id TEXT,
        vendor TEXT,
        product TEXT,
        PRIMARY KEY (cve_id, vendor, product),
        FOREIGN KEY (cve_id) REFERENCES cves(cve_id) ON DELETE CASCADE
    )""")
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS cve_embeddings (
        cve_id TEXT PRIMARY KEY,
        embedding BLOB,
        FOREIGN KEY (cve_id) REFERENCES cves(cve_id) ON DELETE CASCADE
    )""")
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS evaluation_cache (
        cve_id TEXT,
        product TEXT NOT NULL DEFAULT '',
        cached_response TEXT,
        cached_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY (cve_id, product)
    )""")
    conn.commit()
    return conn

def fetch_and_cache_cve(cve_id, db_path):
    """
    On-demand fetch a CVE from NVD API and save it to the SQLite cache if not present.
    """
    client = NVDClient()
    print(f"[*] On-demand fetching {cve_id} from NVD API...")
    try:
        data = client.fetch_cve_by_id(cve_id)
        if not data or not data.get("vulnerabilities"):
            print(f"[!] CVE {cve_id} not found in NVD API.")
            return None
        
        vuln = data["vulnerabilities"][0]
        cve = vuln["cve"]
        
        # Parse details
        published = cve.get("published")
        last_modified = cve.get("lastModified")
        
        descriptions = cve.get("descriptions", [])
        description = ""
        for desc in descriptions:
            if desc.get("lang") == "en":
                description = desc.get("value", "")
                break
        if not description and descriptions:
            description = descriptions[0].get("value", "")
            
        import json
        raw_json = json.dumps(vuln)
        
        with contextlib.closing(sqlite3.connect(db_path)) as conn:
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA foreign_keys = ON;")
            cursor = conn.cursor()
            
            # Delete old child rows to prevent duplicates or orphan entries
            # without cascading deletes to cve_embeddings
            cursor.execute("DELETE FROM cve_cwe WHERE cve_id = ?", (cve_id,))
            cursor.execute("DELETE FROM cve_cvss WHERE cve_id = ?", (cve_id,))
            cursor.execute("DELETE FROM cve_cpes WHERE cve_id = ?", (cve_id,))
            
            # Insert CVE with ON CONFLICT DO UPDATE to preserve embeddings
            cursor.execute(
                """
                INSERT INTO cves (cve_id, published, last_modified, description, raw_json)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(cve_id) DO UPDATE SET
                    published=excluded.published,
                    last_modified=excluded.last_modified,
                    description=excluded.description,
                    raw_json=excluded.raw_json
                """,
                (cve_id, published, last_modified, description, raw_json)
            )
            
            # Parse CWEs
            if "weaknesses" in cve:
                for weakness in cve["weaknesses"]:
                    for desc in weakness.get("description", []):
                        if desc.get("lang") == "en" and desc.get("value"):
                            cwe_val = desc["value"].strip()
                            if cwe_val.startswith("CWE-"):
                                cursor.execute(
                                    "INSERT OR IGNORE INTO cve_cwe (cve_id, cwe_id) VALUES (?, ?)",
                                    (cve_id, cwe_val)
                                )
                                
            # Parse CVSS
            metrics = cve.get("metrics", {})
            cvss_data_list = []
            if "cvssMetricV40" in metrics:
                for m in metrics["cvssMetricV40"]:
                    d = m.get("cvssData", {})
                    cvss_data_list.append(('4.0', d.get("vectorString"), d.get("baseScore"), d.get("attackVector"), d.get("attackComplexity"), d.get("privilegesRequired"), d.get("userInteraction")))
            if "cvssMetricV31" in metrics:
                for m in metrics["cvssMetricV31"]:
                    d = m.get("cvssData", {})
                    cvss_data_list.append(('3.1', d.get("vectorString"), d.get("baseScore"), d.get("attackVector"), d.get("attackComplexity"), d.get("privilegesRequired"), d.get("userInteraction")))
            if "cvssMetricV30" in metrics:
                for m in metrics["cvssMetricV30"]:
                    d = m.get("cvssData", {})
                    cvss_data_list.append(('3.0', d.get("vectorString"), d.get("baseScore"), d.get("attackVector"), d.get("attackComplexity"), d.get("privilegesRequired"), d.get("userInteraction")))
            if "cvssMetricV2" in metrics:
                for m in metrics["cvssMetricV2"]:
                    d = m.get("cvssData", {})
                    cvss_data_list.append(('2.0', d.get("vectorString"), d.get("baseScore"), d.get("accessVector"), d.get("accessComplexity"), None, None))
                    
            for row in cvss_data_list:
                cursor.execute(
                    "INSERT INTO cve_cvss (cve_id, version, vector_string, base_score, av, ac, pr, ui) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (cve_id, *row)
                )
    
            # Parse CPEs
            cpe_data = []
            def walk_nodes(nodes):
                for node in nodes:
                    cpe_matches = node.get("cpeMatch", [])
                    for match in cpe_matches:
                        criteria = match.get("criteria")
                        if criteria and criteria.startswith("cpe:"):
                            parts = criteria.split(":")
                            if len(parts) >= 5:
                                vendor = parts[3].replace("_", " ").replace("-", " ")
                                product = parts[4].replace("_", " ").replace("-", " ")
                                if vendor and vendor != "*":
                                    cpe_data.append((cve_id, vendor, product))
                    children = node.get("children", [])
                    if children:
                        walk_nodes(children)
    
            walk_nodes(cve.get("configurations", []))
            cpe_data_unique = list(set(cpe_data))
            for row in cpe_data_unique:
                cursor.execute(
                    "INSERT OR IGNORE INTO cve_cpes (cve_id, vendor, product) VALUES (?, ?, ?)",
                    row
                )
                
            conn.commit()
            
        print(f"[+] Successfully cached {cve_id} in database.")
        return {
            "cve_id": cve_id,
            "description": description,
            "published": published,
            "last_modified": last_modified
        }
    except Exception as e:
        print(f"[!] Failed to fetch/cache CVE {cve_id} on-demand: {e}")
        return None

def main():
    load_dotenv()
    
    parser = argparse.ArgumentParser(description="Vulnerability Evaluator Pipeline")
    parser.add_argument("--cve", required=True, help="Target CVE ID to evaluate (e.g., CVE-2017-0144)")
    parser.add_argument("--product", help="Target Product/Vendor (optional, used for keyword search)")
    parser.add_argument("--db-path", default="data/cache/nvd.db", help="Path to SQLite CVE database cache")
    parser.add_argument("--cwe-graph", default="data/cwe/cwe_graph.json", help="Path to CWE parent-child graph JSON")
    parser.add_argument("--skip-exploitdb-sync", action="store_true", help="Skip git clone/pull sync for local ExploitDB repository")
    
    args = parser.parse_args()
    
    # Initialize SQLite Cache directory
    db_dir = os.path.dirname(args.db_path)
    if db_dir:
        os.makedirs(db_dir, exist_ok=True)
    conn = init_db(args.db_path)
    try:
        print("=" * 60)
        print(f"[*] Starting Evaluation Pipeline for {args.cve}")
        print("=" * 60)
        
        # 1. Retrieve Target CVE Details
        cursor = conn.cursor()
        cursor.execute("SELECT cve_id, description, published, last_modified FROM cves WHERE cve_id = ?", (args.cve,))
        row = cursor.fetchone()
        
        target_cve_details = None
        if row:
            target_cve_details = {
                "cve_id": row[0],
                "description": row[1],
                "published": row[2],
                "last_modified": row[3]
            }
            print(f"[+] Target CVE found in database cache.")
        else:
            print(f"[*] Target CVE {args.cve} not found in database cache.")
            target_cve_details = fetch_and_cache_cve(args.cve, args.db_path)
            
        if not target_cve_details:
            print(f"[!] Error: Could not retrieve info for CVE {args.cve}.")
            sys.exit(1)
            
        print(f"CVE ID:      {target_cve_details['cve_id']}")
        print(f"Published:   {target_cve_details['published']}")
        print(f"Description: {(target_cve_details['description'] or '')[:150]}...")
        print("-" * 60)
        
        # 2. Sync and Initialize ExploitDB Manager
        mgr = ExploitDBManager()
        if not args.skip_exploitdb_sync:
            print("[*] Checking / Syncing ExploitDB repository...")
            mgr.initialize()  # sync repo + load CSV cve_map
        else:
            # Even when skipping sync, load local CSV to populate cve_map for fallback lookups
            try:
                from src.exploitdb_mgr import parse_files_exploits
                mgr.cve_map = parse_files_exploits(mgr.csv_path)
            except Exception:
                pass  # CSV may not exist yet; fallback will return empty results
        
        # 3. ExploitDB Search and Exploitability Analysis
        print("[*] Searching for exploits related to target CVE...")
        exploits = mgr.search_exploits(
            cve_id=args.cve,
            description=target_cve_details["description"],
            product=args.product
        )
        
        exploit_content = ""
        exploit_source_info = ""
        
        if exploits:
            print(f"[+] Found {len(exploits)} exploit reference(s):")
            # Print top exploits
            for idx, exp in enumerate(exploits[:3], 1):
                print(f"  {idx}. [ID: {exp.get('id')}] - {exp.get('description') or exp.get('title')} (Platform: {exp.get('platform')})")
                
            best_exploit = exploits[0]
            # Attempt to read code
            edb_id = best_exploit.get("id")  # 'id' is the standard key from search_exploits()
            file_path = best_exploit.get("file")
            
            if file_path:
                try:
                    exploit_content = mgr.read_exploit_code(file_path)
                    exploit_source_info = f"Local exploit file: {file_path}"
                    print(f"[+] Successfully loaded local exploit code ({len(exploit_content)} bytes).")
                except Exception as e:
                    print(f"[!] Could not read local exploit file {file_path}: {e}")
                    
            # If code reading failed or local file was not available
            if not exploit_content:
                exploit_content = best_exploit.get("description") or best_exploit.get("title") or ""
                exploit_source_info = "ExploitDB description metadata"
        else:
            print("[-] No exploit references found.")
            exploit_content = target_cve_details["description"]
            exploit_source_info = "NVD description (No exploit code found)"
            
        # 4. LLM-based Exploitability Evaluation
        print("-" * 60)
        print(f"[*] Extracting Exploitability Info using Generative AI (Source: {exploit_source_info})...")
        
        evaluation = {}
        try:
            llm = LLMClient()
            evaluation = llm.analyze_exploit(exploit_content)
        except Exception as e:
            print(f"[!] LLM Client could not be initialized or failed: {e}")
            print("[*] Falling back to mock exploitability evaluation.")
            evaluation = {
                "attack_surface": "ネットワーク経由での特定ポートへのリモートアクセス (Mock)",
                "payload_structure": "悪意のある入力パラメータを含む特定の要求パケット (Mock)",
                "prerequisites": "認証なしでアクセス可能な脆弱なサービス設定 (Mock)"
            }
        
        print("\n--- 悪用可能性評価結果 (Generative AI Analysis) ---")
        print(f"アタックサーフェス (Attack Surface):\n  {evaluation.get('attack_surface', 'N/A')}")
        print(f"ペイロードの構造 (Payload Structure):\n  {evaluation.get('payload_structure', 'N/A')}")
        print(f"実行前提条件 (Prerequisites):\n  {evaluation.get('prerequisites', 'N/A')}")
        print("-" * 60)
        
        # 5. Recommendation System
        print("[*] Finding similar CVEs (Stage 1: Vector Search)...")
        candidates = vector_search(args.db_path, target_cve_details["description"], top_n=10)
        print(f"[+] Vector search returned {len(candidates)} candidates.")
        
        print("[*] Re-ranking candidates (Stage 2: Reranker)...")
        ranked_candidates = rerank(
            candidates=candidates,
            query_cve_id=args.cve,
            cwe_graph_path=args.cwe_graph,
            db_path=args.db_path
        )
        
        print("\n--- 類似脆弱性の推薦結果 (Top 5 Recommendations) ---")
        for idx, cand in enumerate(ranked_candidates[:5], 1):
            c_id = cand["cve_id"]
            # Fetch desc for candidate
            cursor.execute("SELECT description FROM cves WHERE cve_id = ?", (c_id,))
            c_desc_row = cursor.fetchone()
            c_desc = c_desc_row[0][:80] + "..." if c_desc_row else "No description available"
            print(f"  {idx}. {c_id} (Score: {cand.get('similarity_score', cand.get('score', 0.0)):.4f})")
            print(f"     Description: {c_desc}")
            
        print("=" * 60)
        print("[+] Pipeline finished successfully.")
        print("=" * 60)
    finally:
        conn.close()

if __name__ == "__main__":
    main()
