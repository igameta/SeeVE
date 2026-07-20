"""
TF-IDF Generator for CVE Descriptions.
Downloads NVD JSON 2.0 bulk feeds, extracts descriptions,
computes TF-IDF Inverse Document Frequency weights, and saves the result
to data/cve_idf.json.
"""

import os
import json
import gzip
import logging
import argparse
from collections import Counter
import math
import re
import requests
from concurrent.futures import ThreadPoolExecutor, ProcessPoolExecutor, as_completed
from src.core.text import calculate_idf



logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("GenerateIDF")

NVD_FEED_URL_TEMPLATE = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{year}.json.gz"
OUTPUT_PATH = os.path.join("data", "cve_idf.json")

def download_feed(year: int, dest_dir: str = "data/feeds") -> str:
    """
    Downloads the NVD JSON 2.0 bulk feed for a given year.
    Uses requests streaming to save memory and uses User-Agent to avoid 403 errors.
    """
    os.makedirs(dest_dir, exist_ok=True)
    url = NVD_FEED_URL_TEMPLATE.format(year=year)
    dest_path = os.path.join(dest_dir, f"nvdcve-2.0-{year}.json.gz")
    
    if os.path.exists(dest_path):
        logger.info(f"Feed for year {year} already exists locally at {dest_path}. Skipping download.")
        return dest_path
        
    logger.info(f"Downloading feed for year {year} from {url}...")
    headers = {"User-Agent": "VulnerabilityEvaluationSupporter/1.0"}
    
    response = requests.get(url, headers=headers, stream=True)
    response.raise_for_status()
    
    with open(dest_path, "wb") as f:
        for chunk in response.iter_content(chunk_size=8192):
            if chunk:
                f.write(chunk)
                
    logger.info(f"Successfully downloaded feed to {dest_path}")
    return dest_path

def extract_descriptions_from_feed(feed_path: str) -> list:
    """
    Extracts English description strings from a gzipped NVD feed file.
    """
    logger.info(f"Extracting CVE descriptions from {feed_path}...")
    descriptions = []
    
    with gzip.open(feed_path, "rt", encoding="utf-8") as f:
        data = json.load(f)
        
    vulnerabilities = data.get("vulnerabilities", [])
    for item in vulnerabilities:
        cve = item.get("cve", {})
        cve_descriptions = cve.get("descriptions", [])
        for desc in cve_descriptions:
            if desc.get("lang") == "en":
                val = desc.get("value")
                if val:
                    descriptions.append(val)
                    
    logger.info(f"Extracted {len(descriptions)} English descriptions from {feed_path}")
    return descriptions


from typing import Optional

def download_feed_safe(year: int) -> Optional[str]:
    """
    Wrapper around download_feed to handle exceptions gracefully.
    """
    try:
        return download_feed(year)
    except Exception as e:
        logger.error(f"Failed to download feed for year {year}: {e}")
        return None

def main():
    parser = argparse.ArgumentParser(description="Generate TF-IDF weights for CVE descriptions.")
    parser.add_argument(
        "--max-workers",
        type=int,
        default=2,
        help="Maximum number of worker threads (default: 2)."
    )
    args = parser.parse_args()

    logger.info("Starting TF-IDF IDF Weight Generator pipeline...")
    
    # We will process a range of recent years in parallel to construct a representative dictionary
    years = list(range(1999, 2026))    
    try:
        # Download feeds in parallel
        logger.info(f"Downloading feeds in parallel for years: {years}")
        feed_paths = []
        with ThreadPoolExecutor(max_workers=args.max_workers) as executor:
            futures = {executor.submit(download_feed_safe, year): year for year in years}
            for future in as_completed(futures):
                year = futures[future]
                path = future.result()
                if path:
                    feed_paths.append(path)
                    
        if not feed_paths:
            logger.error("No feeds were successfully downloaded. Exiting.")
            return

        # Extract descriptions in parallel
        logger.info("Extracting English descriptions in parallel...")
        all_descriptions = []
        with ProcessPoolExecutor(max_workers=args.max_workers) as executor:
            futures = {executor.submit(extract_descriptions_from_feed, path): path for path in feed_paths}
            for future in as_completed(futures):
                path = futures[future]
                try:
                    descriptions = future.result()
                    all_descriptions.extend(descriptions)
                except Exception as e:
                    logger.error(f"Failed to extract descriptions from {path}: {e}")
                    
        if not all_descriptions:
            logger.error("No descriptions extracted. Cannot calculate IDF.")
            return

        # Calculate IDF using our stub implementation
        idf_dict = calculate_idf(all_descriptions)
        
        # Save to target data/cve_idf.json
        os.makedirs(os.path.dirname(OUTPUT_PATH), exist_ok=True)
        with open(OUTPUT_PATH, "w", encoding="utf-8") as f:
            json.dump(idf_dict, f, indent=4)
            
        logger.info(f"TF-IDF weights dictionary saved to {OUTPUT_PATH}")
        print("IDF generator run complete.")
    except Exception as e:
        logger.error(f"Failed to run TF-IDF generator: {e}")
        raise e

if __name__ == "__main__":
    main()
