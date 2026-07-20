import os
import sys
import time
import json
import sqlite3
import argparse
import logging
from typing import List, Dict, Any, Optional

# Set up logging
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger("FetchNVD")

# Ensure the project root is in sys.path to support absolute imports of src.*
project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

try:
    from src.api.nvd_client import NVDClient
except ImportError as e:
    logger.error("Failed to import NVDClient from src.api.nvd_client. Ensure PYTHONPATH is correct.")
    raise e


def init_db(db_path: str) -> None:
    """
    Initializes the SQLite database with the required schema.
    """
    db_dir = os.path.dirname(db_path)
    if db_dir:
        os.makedirs(db_dir, exist_ok=True)
        
    logger.info(f"Initializing database at {db_path}...")
    conn = sqlite3.connect(db_path)
    # Enable WAL mode and foreign key support
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA foreign_keys = ON;")
    cursor = conn.cursor()
    
    # 1. cves table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS cves (
        cve_id TEXT PRIMARY KEY,
        published TEXT,
        last_modified TEXT,
        description TEXT,
        raw_json TEXT
    );
    """)
    
    # 2. cve_cwe table (Primary key is (cve_id, cwe_id))
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS cve_cwe (
        cve_id TEXT,
        cwe_id TEXT,
        PRIMARY KEY (cve_id, cwe_id),
        FOREIGN KEY (cve_id) REFERENCES cves(cve_id) ON DELETE CASCADE
    );
    """)
    
    # 3. cve_cvss table (Primary key is (cve_id, version))
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS cve_cvss (
        cve_id TEXT,
        version TEXT,
        vector_string TEXT,
        base_score REAL,
        av TEXT,
        ac TEXT,
        pr TEXT,
        ui TEXT,
        PRIMARY KEY (cve_id, version),
        FOREIGN KEY (cve_id) REFERENCES cves(cve_id) ON DELETE CASCADE
    );
    """)
    
    # 4. cve_cpes table (New)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS cve_cpes (
        cve_id TEXT,
        vendor TEXT,
        product TEXT,
        PRIMARY KEY (cve_id, vendor, product),
        FOREIGN KEY (cve_id) REFERENCES cves(cve_id) ON DELETE CASCADE
    );
    """)

    # 5. cve_embeddings table (New)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS cve_embeddings (
        cve_id TEXT PRIMARY KEY,
        embedding BLOB,
        FOREIGN KEY (cve_id) REFERENCES cves(cve_id) ON DELETE CASCADE
    );
    """)
    
    # Create index on cwe_id to optimize searches
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_cve_cwe_cwe ON cve_cwe(cwe_id);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_cve_cpes_vendor ON cve_cpes(vendor);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_cve_cpes_product ON cve_cpes(product);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_cves_published ON cves(published);")
    
    conn.commit()
    conn.close()
    logger.info("Database initialized successfully.")


def save_vulnerabilities(conn: sqlite3.Connection, vulnerabilities: List[Dict[str, Any]]) -> None:
    """
    Parses and saves a batch of vulnerabilities into the database.
    """
    cursor = conn.cursor()
    
    cve_data = []
    cwe_data = []
    cvss_data = []
    cpe_data = []
    
    for vuln in vulnerabilities:
        cve = vuln.get("cve")
        if not cve:
            continue
            
        cve_id = cve.get("id")
        if not cve_id:
            continue
            
        published = cve.get("published")
        last_modified = cve.get("lastModified")
        
        # Parse descriptions (prefer English 'en')
        descriptions = cve.get("descriptions", [])
        description = ""
        for desc in descriptions:
            if desc.get("lang") == "en":
                description = desc.get("value", "")
                break
        if not description and descriptions:
            description = descriptions[0].get("value", "")
            
        # Serialize the individual CVE object to raw JSON
        raw_json = json.dumps(cve)
        cve_data.append((cve_id, published, last_modified, description, raw_json))
        
        # Parse weaknesses (CWE IDs)
        weaknesses = cve.get("weaknesses", [])
        cwe_ids = set()
        for w in weaknesses:
            desc_list = w.get("description", [])
            for desc in desc_list:
                cwe_val = desc.get("value", "").strip()
                if cwe_val:
                    cwe_ids.add(cwe_val)
                    
        for cwe_id in cwe_ids:
            cwe_data.append((cve_id, cwe_id))
            
        # Parse CVSS metrics
        metrics = cve.get("metrics", {})
        version_keys = [
            ("4.0", "cvssMetricV40"),
            ("3.1", "cvssMetricV31"),
            ("3.0", "cvssMetricV30"),
            ("2.0", "cvssMetricV2")
        ]
        
        for version_str, key in version_keys:
            metric_list = metrics.get(key, [])
            if not metric_list:
                continue
                
            # Pick primary metric if available, otherwise pick the first
            selected_metric = None
            for m in metric_list:
                if m.get("type") == "Primary":
                    selected_metric = m
                    break
            if not selected_metric:
                selected_metric = metric_list[0]
                
            cvss_data_obj = selected_metric.get("cvssData")
            if not cvss_data_obj:
                continue
                
            vector_string = cvss_data_obj.get("vectorString")
            base_score_raw = cvss_data_obj.get("baseScore")
            base_score = float(base_score_raw) if base_score_raw is not None else None
            
            # Map parameters based on version
            if version_str == "2.0":
                av = cvss_data_obj.get("accessVector")
                ac = cvss_data_obj.get("accessComplexity")
                pr = None
                ui = None
            else:
                av = cvss_data_obj.get("attackVector")
                ac = cvss_data_obj.get("attackComplexity")
                pr = cvss_data_obj.get("privilegesRequired")
                ui = cvss_data_obj.get("userInteraction")
                
            cvss_data.append((cve_id, version_str, vector_string, base_score, av, ac, pr, ui))

        # Parse CPEs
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
            
    try:
        # Delete old child rows for the batch to prevent duplicates or orphan entries
        # without cascading deletes to cve_embeddings
        cve_ids_batch = [(cve[0],) for cve in cve_data]
        cursor.executemany("DELETE FROM cve_cwe WHERE cve_id = ?", cve_ids_batch)
        cursor.executemany("DELETE FROM cve_cvss WHERE cve_id = ?", cve_ids_batch)
        cursor.executemany("DELETE FROM cve_cpes WHERE cve_id = ?", cve_ids_batch)

        cursor.executemany(
            """
            INSERT INTO cves (cve_id, published, last_modified, description, raw_json)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(cve_id) DO UPDATE SET
                published=excluded.published,
                last_modified=excluded.last_modified,
                description=excluded.description,
                raw_json=excluded.raw_json
            """,
            cve_data
        )
        cursor.executemany(
            """
            INSERT OR IGNORE INTO cve_cwe (cve_id, cwe_id)
            VALUES (?, ?)
            """,
            cwe_data
        )
        cursor.executemany(
            """
            INSERT OR REPLACE INTO cve_cvss (cve_id, version, vector_string, base_score, av, ac, pr, ui)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            cvss_data
        )
        # Deduplicate cpe_data
        cpe_data_unique = list(set(cpe_data))
        cursor.executemany(
            """
            INSERT OR IGNORE INTO cve_cpes (cve_id, vendor, product)
            VALUES (?, ?, ?)
            """,
            cpe_data_unique
        )
        conn.commit()
    except Exception as e:
        conn.rollback()
        logger.error(f"Failed to commit batch to database: {e}")
        raise e


def main():
    parser = argparse.ArgumentParser(description="Fetch and cache NVD CVE data.")
    parser.add_argument(
        "--db-path",
        type=str,
        default=os.path.join(project_root, "data/cache/nvd.db"),
        help="Path to the SQLite database where CVEs will be stored."
    )
    parser.add_argument(
        "--results-per-page",
        type=int,
        default=2000,
        help="Number of results per page to fetch (default: 2000)."
    )
    parser.add_argument(
        "--max-pages",
        type=int,
        default=None,
        help="Maximum number of pages to fetch (useful for testing/verification)."
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=None,
        help="Delay in seconds between requests. Auto-selected by default based on API key availability."
    )
    parser.add_argument(
        "--start-index",
        type=int,
        default=0,
        help="Start index for pagination (default: 0)."
    )
    parser.add_argument(
        "--api-key",
        type=str,
        default=None,
        help="NVD API key (overrides environment variable)."
    )
    args = parser.parse_args()
    
    # Initialize the database
    init_db(args.db_path)
    
    # Initialize NVD Client
    client = NVDClient(api_key=args.api_key)
    
    # Determine the request delay
    if args.delay is not None:
        sleep_time = args.delay
    else:
        # Use NVD guidelines: 1.0s delay with API key, 6.0s delay without API key
        sleep_time = 1.0 if client.api_key else 6.0
    logger.info(f"Using delay of {sleep_time:.2f} seconds between requests.")
    
    start_index = args.start_index
    total_results = None
    page_count = 0
    
    conn = sqlite3.connect(args.db_path)
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA foreign_keys = ON;")
    
    try:
        while True:
            try:
                data = client.fetch_page(start_index, results_per_page=args.results_per_page)
            except Exception as e:
                logger.error(f"Failed to retrieve data at startIndex {start_index}: {e}")
                logger.error(f"To resume later, run: python src/batch/fetch_nvd.py --start-index {start_index} --results-per-page {args.results_per_page}")
                sys.exit(1)
                
            vulnerabilities = data.get("vulnerabilities", [])
            if not vulnerabilities:
                logger.info("No more vulnerabilities returned from NVD.")
                break
                
            # Get total results dynamically from first response
            if total_results is None:
                total_results = data.get("totalResults", 0)
                logger.info(f"Dynamic totalResults retrieved from NVD: {total_results}")
                
            # Save fetched data
            save_vulnerabilities(conn, vulnerabilities)
            logger.info(
                f"Successfully processed and stored {len(vulnerabilities)} CVEs "
                f"(Range: {start_index} to {start_index + len(vulnerabilities) - 1})."
            )
            
            page_count += 1
            if args.max_pages is not None and page_count >= args.max_pages:
                logger.info(f"Reached max pages limit ({args.max_pages}). Stopping.")
                break
                
            start_index += args.results_per_page
            if total_results is not None and start_index >= total_results:
                logger.info(f"Fetched all {total_results} CVEs successfully.")
                break
                
            logger.info(f"Sleeping for {sleep_time:.2f} seconds to respect NVD rate limits...")
            time.sleep(sleep_time)
    finally:
        conn.close()


if __name__ == "__main__":
    main()
