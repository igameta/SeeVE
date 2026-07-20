"""
Direct Embedding Generator.
Streams CVE records from the SQLite database, extracts embedding features on the fly,
generates embeddings synchronously in batches using the OpenAI API,
and directly inserts them into the cve_embeddings table.
Supports incremental updates (skips already embedded CVEs) and rate-limit retries.
"""

import os
import sys
import time
import sqlite3
import argparse
import logging
import numpy as np
from openai import OpenAI, RateLimitError
from dotenv import load_dotenv

# Set up logging
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger("GenerateEmbeddingsDirect")

# Ensure project root is in sys.path
project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

try:
    from src.util.cve_utils import extract_features, format_document
except ImportError as e:
    logger.error("Failed to import extract_features or format_document from cve_utils.py.")
    raise e


def get_embeddings_with_retry(client: OpenAI, texts: list, model: str, max_retries: int = 5, base_delay: float = 2.0) -> tuple[list, bool]:
    """
    Calls OpenAI Embeddings API with exponential backoff.
    Returns a tuple: (embeddings_list, encountered_rate_limit_bool)
    """
    encountered_rate_limit = False
    for attempt in range(max_retries):
        try:
            response = client.embeddings.create(input=texts, model=model)
            return [data.embedding for data in response.data], encountered_rate_limit
        except RateLimitError as e:
            encountered_rate_limit = True
            delay = base_delay * (2 ** attempt)
            logger.warning(
                f"OpenAI API rate limit hit (429). "
                f"Retrying in {delay:.2f} seconds (Attempt {attempt + 1}/{max_retries})..."
            )
            time.sleep(delay)
        except Exception as e:
            delay = base_delay * (2 ** attempt)
            logger.warning(
                f"OpenAI API call failed: {e}. "
                f"Retrying in {delay:.2f} seconds (Attempt {attempt + 1}/{max_retries})..."
            )
            time.sleep(delay)
            
    raise RuntimeError(f"OpenAI API call failed after {max_retries} attempts.")


def main():
    parser = argparse.ArgumentParser(description="Directly generate and save CVE embeddings using OpenAI API.")
    parser.add_argument(
        "--db-path",
        type=str,
        default=os.path.join(project_root, "data/cache/nvd.db"),
        help="Path to the SQLite database containing CVEs (default: data/cache/nvd.db)."
    )
    parser.add_argument(
        "--model",
        type=str,
        default="text-embedding-3-small",
        help="OpenAI embedding model to use (default: text-embedding-3-small)."
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        default=2048,
        help="Number of records to embed in a single API request (default: 2048, max: 2048)."
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=0.0,
        help="Optional delay in seconds between API requests to prevent rate limit issues (default: 0.0)."
    )
    args = parser.parse_args()

    if not os.path.exists(args.db_path):
        logger.error(f"Database not found at {args.db_path}. Please fetch NVD data first.")
        sys.exit(1)

    # Load environment variables from .env
    load_dotenv()

    # Initialize OpenAI Client (expects OPENAI_API_KEY env)
    if not os.getenv("OPENAI_API_KEY"):
        logger.error("OPENAI_API_KEY environment variable is not set. Please add it to your .env file.")
        sys.exit(1)

    # Disable SDK default retries to handle 429s ourselves for congestion control
    client = OpenAI(max_retries=0)

    logger.info(f"Connecting to database: {args.db_path}")
    conn = sqlite3.connect(args.db_path)
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA foreign_keys = ON;")
    # Ensure cve_embeddings table exists
    cursor = conn.cursor()
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS cve_embeddings (
        cve_id TEXT PRIMARY KEY,
        embedding BLOB,
        FOREIGN KEY (cve_id) REFERENCES cves(cve_id) ON DELETE CASCADE
    );
    """)
    conn.commit()

    # Query only cve_ids that DO NOT have an embedding already (incremental/resume)
    # Fetching only cve_id avoids loading raw_json into memory for all 367k records at once!
    cursor.execute("""
        SELECT c.cve_id 
        FROM cves c 
        LEFT JOIN cve_embeddings e ON c.cve_id = e.cve_id 
        WHERE e.cve_id IS NULL
    """)
    cve_ids = [row[0] for row in cursor.fetchall()]
    total_to_process = len(cve_ids)

    logger.info(f"Total CVEs in database: {cursor.execute('SELECT COUNT(*) FROM cves').fetchone()[0]}")
    logger.info(f"CVEs already embedded: {cursor.execute('SELECT COUNT(*) FROM cve_embeddings').fetchone()[0]}")
    logger.info(f"CVEs remaining to embed: {total_to_process}")

    if total_to_process == 0:
        logger.info("All CVEs are already embedded. Nothing to do!")
        conn.close()
        sys.exit(0)

    # Process in batches
    batch_size_limit = min(max(args.batch_size, 1), 2048)
    token_char_limit = 800000  # ~200,000 tokens (safe limit under OpenAI's 300,000 token request limit)
    
    processed_count = 0
    current_delay = args.delay  # Starts at the CLI delay value (default: 0.0)

    # Separate cursors for reading and writing to prevent state collisions
    read_cursor = conn.cursor()
    write_cursor = conn.cursor()

    def process_and_save(ids: list, texts: list) -> bool:
        nonlocal current_delay
        try:
            logger.info(f"Requesting embeddings for batch of {len(texts)} CVEs...")
            embeddings, hit_limit = get_embeddings_with_retry(client, texts, args.model)
            
            # Dynamic cooldown adjustment (congestion control)
            if hit_limit:
                current_delay = min(current_delay + 3.0, 15.0)
                logger.info(f"Rate limit was hit. Increasing dynamic cooldown to {current_delay:.2f} seconds.")
            else:
                # Decay the cooldown delay slowly if requests succeed cleanly
                current_delay = max(current_delay - 0.5, args.delay)
                if current_delay > args.delay:
                    logger.info(f"Requests succeeding cleanly. Decaying dynamic cooldown to {current_delay:.2f} seconds.")
            
            db_entries = []
            for cve_id, vec in zip(ids, embeddings):
                vec_np = np.array(vec, dtype=np.float32)
                db_entries.append((cve_id, sqlite3.Binary(vec_np.tobytes())))

            write_cursor.executemany("INSERT OR REPLACE INTO cve_embeddings (cve_id, embedding) VALUES (?, ?)", db_entries)
            conn.commit()
            logger.info(f"Successfully saved {len(texts)} embeddings.")
        except Exception as e:
            logger.error(f"Failed to process batch of {len(texts)} CVEs: {e}")
            raise e

    try:
        current_ids = []
        current_texts = []
        current_chars = 0

        # Loop through cve_ids in chunks
        for i in range(0, total_to_process, batch_size_limit):
            chunk_ids = cve_ids[i:i + batch_size_limit]
            
            # Fetch details for ONLY the current chunk of IDs, sub-chunked to avoid SQLite limit (max 900 variables)
            rows = []
            for j in range(0, len(chunk_ids), 900):
                sub_chunk = chunk_ids[j:j + 900]
                placeholders = ",".join("?" for _ in sub_chunk)
                read_cursor.execute(
                    f"SELECT cve_id, description, raw_json FROM cves WHERE cve_id IN ({placeholders})",
                    sub_chunk
                )
                rows.extend(read_cursor.fetchall())
            
            for cve_id, description, raw_json in rows:
                features = extract_features(raw_json)
                doc_text = format_document(cve_id, description, features)
                if not doc_text:
                    continue
                    
                # Truncate exceptionally long text to avoid individual document limit (8192 tokens)
                if len(doc_text) > 30000:
                    doc_text = doc_text[:30000] + "... [truncated]"
                    
                doc_len = len(doc_text)
                
                # If adding this would exceed limit, send the current batch first
                if len(current_texts) >= batch_size_limit or (current_chars + doc_len) > token_char_limit:
                    if current_texts:
                        process_and_save(current_ids, current_texts)
                        processed_count += len(current_texts)
                        logger.info(f"Overall Progress: {processed_count}/{total_to_process} embeddings saved.")
                        
                        # Sleep for the dynamic cooldown delay
                        sleep_time = max(current_delay, args.delay)
                        if sleep_time > 0:
                            logger.info(f"Sleeping for {sleep_time:.2f} seconds cooldown...")
                            time.sleep(sleep_time)
                    # Reset
                    current_ids = []
                    current_texts = []
                    current_chars = 0
                    
                current_ids.append(cve_id)
                current_texts.append(doc_text)
                current_chars += doc_len
            
        # Send remaining items
        if current_texts:
            process_and_save(current_ids, current_texts)
            processed_count += len(current_texts)
            logger.info(f"Overall Progress: {processed_count}/{total_to_process} embeddings saved.")

    except Exception as e:
        logger.error(f"Execution failed: {e}")
        sys.exit(1)
    finally:
        conn.close()
        logger.info("Database connection closed cleanly.")


if __name__ == "__main__":
    main()
