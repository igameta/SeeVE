"""
Embedding Importer.
Parses the output JSONL file returned by the OpenAI Batch API (Embeddings),
converts the float array embeddings into binary blobs (numpy float32),
and inserts them into the cve_embeddings SQLite database.
"""

import os
import sys
import json
import sqlite3
import argparse
import logging
import numpy as np

# Set up logging
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger("ImportEmbeddings")

# Ensure project root is in sys.path
project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
if project_root not in sys.path:
    sys.path.insert(0, project_root)


def main():
    parser = argparse.ArgumentParser(description="Import OpenAI Batch API embedding results into SQLite database.")
    parser.add_argument(
        "--batch-output",
        type=str,
        required=True,
        help="Path to the OpenAI Batch API output JSONL file (containing the results)."
    )
    parser.add_argument(
        "--db-path",
        type=str,
        default=os.path.join(project_root, "data/cache/nvd.db"),
        help="Path to the SQLite database where embeddings will be saved (default: data/cache/nvd.db)."
    )
    parser.add_argument(
        "--table-name",
        type=str,
        default="cve_embeddings",
        help="SQLite table name for storing the embeddings (default: cve_embeddings)."
    )
    args = parser.parse_args()

    if not os.path.exists(args.batch_output):
        logger.error(f"Batch output file not found at: {args.batch_output}")
        sys.exit(1)

    db_dir = os.path.dirname(args.db_path)
    if db_dir:
        os.makedirs(db_dir, exist_ok=True)

    logger.info(f"Connecting to database: {args.db_path}")
    conn = sqlite3.connect(args.db_path)
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA foreign_keys = ON;")
    cursor = conn.cursor()

    # Ensure table exists
    cursor.execute(f"""
    CREATE TABLE IF NOT EXISTS {args.table_name} (
        cve_id TEXT PRIMARY KEY,
        embedding BLOB
    );
    """)
    conn.commit()

    logger.info(f"Parsing batch output from {args.batch_output}...")
    
    embeddings_to_insert = []
    failed_requests_count = 0
    total_parsed = 0
    batch_size = 5000

    with open(args.batch_output, "r", encoding="utf-8") as f:
        for line_num, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue

            try:
                record = json.loads(line)
            except Exception as e:
                logger.error(f"Line {line_num}: Failed to parse JSON: {e}")
                continue

            # Parse custom_id to get CVE ID
            custom_id = record.get("custom_id", "")
            if not custom_id.startswith("req-"):
                logger.warning(f"Line {line_num}: Unexpected custom_id '{custom_id}'. Skipping.")
                continue
            
            cve_id = custom_id[4:]  # Remove "req-" prefix

            # Check for API-level errors
            error = record.get("error")
            response = record.get("response")
            if error or not response or response.get("status_code") != 200:
                logger.warning(f"Line {line_num}: Request failed for {cve_id}. Error: {error or response}")
                failed_requests_count += 1
                continue

            # Extract embedding array
            try:
                body = response.get("body", {})
                data_list = body.get("data", [])
                if not data_list:
                    raise ValueError("Empty data list in embedding response")
                
                embedding_vector = data_list[0].get("embedding")
                if not embedding_vector:
                    raise ValueError("No embedding vector found in response body data")

                # Convert to numpy float32 and then serialize to binary blob
                vec_np = np.array(embedding_vector, dtype=np.float32)
                embedding_blob = vec_np.tobytes()

                # Store as sqlite3.Binary blob
                embeddings_to_insert.append((cve_id, sqlite3.Binary(embedding_blob)))
                total_parsed += 1

                if len(embeddings_to_insert) >= batch_size:
                    try:
                        cursor.executemany(
                            f"INSERT OR REPLACE INTO {args.table_name} (cve_id, embedding) VALUES (?, ?)",
                            embeddings_to_insert
                        )
                        conn.commit()
                        logger.info(f"Inserted a batch of {len(embeddings_to_insert)} embeddings...")
                        embeddings_to_insert = []
                    except Exception as e:
                        conn.rollback()
                        logger.error(f"Failed to write embeddings chunk: {e}")
                        raise e

            except Exception as e:
                logger.error(f"Line {line_num}: Failed to extract embedding for {cve_id}: {e}")
                failed_requests_count += 1
                continue

    if total_parsed == 0:
        logger.warning("No valid embeddings were found to import.")
        conn.close()
        sys.exit(0)

    logger.info(f"Successfully parsed {total_parsed} embeddings overall. Failed/skipped: {failed_requests_count}.")

    if embeddings_to_insert:
        logger.info(f"Writing remaining {len(embeddings_to_insert)} embeddings to table '{args.table_name}'...")
        try:
            cursor.executemany(
                f"INSERT OR REPLACE INTO {args.table_name} (cve_id, embedding) VALUES (?, ?)",
                embeddings_to_insert
            )
            conn.commit()
            logger.info(f"Import complete! Successfully saved all embeddings.")
        except Exception as e:
            conn.rollback()
            logger.error(f"Failed to write remaining embeddings to SQLite database: {e}")
            raise e
    else:
        logger.info(f"Import complete! Successfully saved all embeddings.")
        
    conn.close()


if __name__ == "__main__":
    main()
