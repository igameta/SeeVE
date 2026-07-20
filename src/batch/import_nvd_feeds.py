"""
NVD Feed Importer.
Reads the downloaded NVD JSON 2.0 bulk feed files (.json.gz) in data/feeds/,
extracts all vulnerabilities, and imports them into the SQLite database (data/cache/nvd.db).
This allows local population of all 36.7k+ CVEs in minutes without hitting NVD API limits.
"""

import os
import sys
import gzip
import json
import sqlite3
import argparse
import logging
from typing import List, Dict, Any

# Set up logging
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger("ImportNVDFeeds")

# Ensure project root is in sys.path
project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

try:
    from src.batch.fetch_nvd import save_vulnerabilities, init_db
except ImportError as e:
    logger.error("Failed to import save_vulnerabilities or init_db from fetch_nvd.py.")
    raise e


def process_feed_file(feed_path: str, conn: sqlite3.Connection, batch_size: int = 5000) -> int:
    """
    Reads a single gzipped JSON feed file and imports its vulnerabilities to SQLite in batches.
    """
    logger.info(f"Reading CVE feed from {feed_path}...")
    try:
        with gzip.open(feed_path, "rt", encoding="utf-8") as f:
            data = json.load(f)
    except Exception as e:
        logger.error(f"Failed to open/parse {feed_path}: {e}")
        return 0

    vulnerabilities = data.get("vulnerabilities", [])
    total_vulns = len(vulnerabilities)
    logger.info(f"Found {total_vulns} vulnerabilities in {os.path.basename(feed_path)}")

    if total_vulns == 0:
        return 0

    # Insert in chunks of batch_size
    imported_count = 0
    for i in range(0, total_vulns, batch_size):
        chunk = vulnerabilities[i:i + batch_size]
        try:
            save_vulnerabilities(conn, chunk)
            imported_count += len(chunk)
            logger.info(f"Progress: Imported {imported_count}/{total_vulns} from {os.path.basename(feed_path)}")
        except Exception as e:
            logger.error(f"Failed to import chunk starting at index {i} in {feed_path}: {e}")
            raise e

    return total_vulns


def main():
    parser = argparse.ArgumentParser(description="Import locally downloaded NVD JSON 2.0 bulk feeds into SQLite.")
    parser.add_argument(
        "--feeds-dir",
        type=str,
        default=os.path.join(project_root, "data/feeds"),
        help="Directory containing the downloaded .json.gz NVD feeds (default: data/feeds)."
    )
    parser.add_argument(
        "--db-path",
        type=str,
        default=os.path.join(project_root, "data/cache/nvd.db"),
        help="Path to the destination SQLite database (default: data/cache/nvd.db)."
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        default=5000,
        help="Number of CVE records to import in a single transaction (default: 5000)."
    )
    args = parser.parse_args()

    if not os.path.exists(args.feeds_dir):
        logger.error(f"Feeds directory not found at: {args.feeds_dir}")
        sys.exit(1)

    # Find all gzipped JSON feed files
    feed_files = sorted([
        os.path.join(args.feeds_dir, f)
        for f in os.listdir(args.feeds_dir)
        if f.startswith("nvdcve-2.0-") and f.endswith(".json.gz")
    ])

    if not feed_files:
        logger.error(f"No NVD 2.0 JSON feeds found in {args.feeds_dir}. Run generate_idf.py or download them first.")
        sys.exit(1)

    logger.info(f"Found {len(feed_files)} feed files to import.")

    # Initialize the database schema
    init_db(args.db_path)

    # Enable WAL and Foreign Keys on the database file
    conn = sqlite3.connect(args.db_path)
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA foreign_keys = ON;")

    try:
        total_imported = 0
        for feed_path in feed_files:
            try:
                count = process_feed_file(feed_path, conn, args.batch_size)
                total_imported += count
            except Exception as e:
                logger.error(f"Terminating import pipeline due to error in {feed_path}: {e}")
                sys.exit(1)
    finally:
        conn.close()

    logger.info(f"NVD feeds import complete! Imported {total_imported} CVEs into {args.db_path}.")


if __name__ == "__main__":
    main()
