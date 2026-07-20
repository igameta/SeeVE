"""
Embedding Document Generator.
Extracts CVE raw_json details from SQLite cache (CPEs, CWEs, CVSS, and Reference tags)
and builds a formatted, structured document optimized for OpenAI/vector embedding.
Allows exporting to SQLite table, custom JSONL, or OpenAI Batch API format.
"""

import os
import sys
import json
import sqlite3
import argparse
import logging
# Set up logging
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger("GenerateEmbeddingDocs")

# Ensure the project root is in sys.path
project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

from src.util.cve_utils import extract_features, format_document, generate_cve_embedding_text


def main():
    parser = argparse.ArgumentParser(description="Create structured documents from SQLite CVE cache for vector embedding.")
    parser.add_argument(
        "--db-path",
        type=str,
        default=os.path.join(project_root, "data/cache/nvd.db"),
        help="Path to the SQLite database containing raw NVD cache (default: data/cache/nvd.db)."
    )
    parser.add_argument(
        "--output-table",
        type=str,
        default=None,
        help="SQLite table name to save generated documents (default: None)."
    )
    parser.add_argument(
        "--output-jsonl",
        type=str,
        default=None,
        help="Optional path to output a standard JSONL file containing {'cve_id': ..., 'doc_text': ...}."
    )
    parser.add_argument(
        "--output-openai-batch",
        type=str,
        default=None,
        help="Optional path to output a JSONL file formatted for OpenAI's Batch API (Embeddings)."
    )
    parser.add_argument(
        "--model",
        type=str,
        default="text-embedding-3-small",
        help="Model identifier to use in OpenAI Batch format (default: text-embedding-3-small)."
    )
    parser.add_argument(
        "--dimensions",
        type=int,
        default=None,
        help="Optional dimension parameter for OpenAI Batch embedding requests."
    )
    parser.add_argument(
        "--preview-limit",
        type=int,
        default=3,
        help="Number of document previews to display on stdout (default: 3)."
    )
    args = parser.parse_args()

    if not os.path.exists(args.db_path):
        logger.error(f"SQLite database not found at {args.db_path}. Run fetch_nvd.py first.")
        sys.exit(1)

    logger.info(f"Connecting to SQLite database: {args.db_path}")
    conn = sqlite3.connect(args.db_path)
    cursor = conn.cursor()

    try:
        # Check if table 'cves' exists
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='cves'")
        if not cursor.fetchone():
            logger.error("The 'cves' table does not exist in the database. Ensure database is populated.")
            sys.exit(1)

        # Retrieve CVE count
        cursor.execute("SELECT COUNT(*) FROM cves")
        total_cves = cursor.fetchone()[0]
        logger.info(f"Found {total_cves} CVE records to process.")

        if total_cves == 0:
            logger.warning("No CVE records found to process. Exiting.")
            sys.exit(0)

        # Create output table if requested
        if args.output_table:
            logger.info(f"Creating output table '{args.output_table}' if not exists...")
            cursor.execute(f"""
            CREATE TABLE IF NOT EXISTS {args.output_table} (
                cve_id TEXT PRIMARY KEY,
                doc_text TEXT
            );
            """)
            conn.commit()

        # We will open files for writing before we start fetching, to avoid OOM
        if args.output_jsonl:
            logger.info(f"Writing documents to standard JSONL: {args.output_jsonl}")
            os.makedirs(os.path.dirname(os.path.abspath(args.output_jsonl)), exist_ok=True)
            f_jsonl = open(args.output_jsonl, "w", encoding="utf-8")
        else:
            f_jsonl = None

        if args.output_openai_batch:
            logger.info(f"Writing documents to OpenAI Batch JSONL: {args.output_openai_batch}")
            os.makedirs(os.path.dirname(os.path.abspath(args.output_openai_batch)), exist_ok=True)
            f_openai = open(args.output_openai_batch, "w", encoding="utf-8")
        else:
            f_openai = None

        # Query all records
        cursor.execute("SELECT cve_id, description, raw_json FROM cves")
        
        preview_count = 0
        batch_size = 5000
        total_processed = 0

        while True:
            rows = cursor.fetchmany(batch_size)
            if not rows:
                break

            processed_docs = []
            for row in rows:
                cve_id, description, raw_json = row
                features = extract_features(raw_json)
                doc_text = format_document(cve_id, description, features)
                processed_docs.append((cve_id, doc_text))

                if preview_count < args.preview_limit:
                    print("=" * 60)
                    print(f"--- Document Preview ({preview_count + 1}/{args.preview_limit}) ---")
                    print(doc_text)
                    print("=" * 60)
                    preview_count += 1

            # Write to SQLite output table
            if args.output_table:
                try:
                    conn.executemany(
                        f"INSERT OR REPLACE INTO {args.output_table} (cve_id, doc_text) VALUES (?, ?)",
                        processed_docs
                    )
                    conn.commit()
                except Exception as e:
                    conn.rollback()
                    logger.error(f"Failed to write to SQLite table: {e}")
                    raise e

            # Write to JSONL files
            if f_jsonl:
                for cve_id, doc_text in processed_docs:
                    f_jsonl.write(json.dumps({"cve_id": cve_id, "doc_text": doc_text}, ensure_ascii=False) + "\n")
                    
            if f_openai:
                for cve_id, doc_text in processed_docs:
                    body = {
                        "model": args.model,
                        "input": doc_text
                    }
                    if args.dimensions is not None:
                        body["dimensions"] = args.dimensions

                    batch_req = {
                        "custom_id": f"req-{cve_id}",
                        "method": "POST",
                        "url": "/v1/embeddings",
                        "body": body
                    }
                    f_openai.write(json.dumps(batch_req, ensure_ascii=False) + "\n")
                    
            total_processed += len(processed_docs)
            logger.info(f"Processed {total_processed} documents...")

        if f_jsonl:
            f_jsonl.close()
            logger.info("Standard JSONL export complete.")
            
        if f_openai:
            f_openai.close()
            logger.info("OpenAI Batch JSONL export complete.")
            
        if args.output_table:
            logger.info(f"Successfully saved all to table '{args.output_table}'.")

    finally:
        conn.close()
    
    logger.info("Document generation complete.")


if __name__ == "__main__":
    main()
