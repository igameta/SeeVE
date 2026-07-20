#!/usr/bin/env python3
"""
CWE Hierarchy Extractor
Downloads MITRE CWE XML, unzips it, parses relationships,
and saves them as a directed graph (parent-child edges) in JSON.
"""

import os
import sys
import zipfile
import json
import logging
import time
import shutil
import xml.etree.ElementTree as ET
import requests

# Set up logging to stdout
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger(__name__)

# Base directories
BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
CWE_DIR = os.path.join(BASE_DIR, "data", "cwe")
ZIP_URL = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"
ZIP_PATH = os.path.join(CWE_DIR, "cwec_latest.xml.zip")
XML_PATH = os.path.join(CWE_DIR, "cwec_latest.xml")
GRAPH_JSON_PATH = os.path.join(CWE_DIR, "cwe_graph.json")

def download_cwe_zip(url: str, dest_path: str, max_retries: int = 3, backoff_factor: float = 2.0):
    """
    Downloads the CWE XML zip file with retry logic and exponential backoff.
    """
    headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"}
    temp_path = dest_path + ".tmp"
    
    for attempt in range(1, max_retries + 1):
        try:
            logger.info(f"Downloading {url} (Attempt {attempt}/{max_retries})...")
            response = requests.get(url, headers=headers, stream=True, timeout=60)
            response.raise_for_status()
            
            # Write to temp file
            with open(temp_path, "wb") as f:
                for chunk in response.iter_content(chunk_size=8192):
                    if chunk:
                        f.write(chunk)
            
            # Atomically replace
            os.replace(temp_path, dest_path)
            logger.info(f"Successfully downloaded zip to {dest_path}")
            return
        except requests.RequestException as e:
            logger.warning(f"Download failed on attempt {attempt}: {e}")
            if os.path.exists(temp_path):
                try:
                    os.remove(temp_path)
                except Exception:
                    pass
            if attempt == max_retries:
                raise RuntimeError(f"Failed to download CWE zip after {max_retries} attempts.") from e
            sleep_time = backoff_factor ** attempt
            logger.info(f"Retrying in {sleep_time:.2f} seconds...")
            time.sleep(sleep_time)

def extract_zip(zip_path: str, dest_dir: str, target_filename: str):
    """
    Extracts the target file from the zip archive to the destination directory.
    """
    logger.info(f"Extracting XML from {zip_path}...")
    if not zipfile.is_zipfile(zip_path):
        raise ValueError(f"Downloaded file {zip_path} is not a valid zip archive.")
        
    with zipfile.ZipFile(zip_path, "r") as z:
        namelist = z.namelist()
        # Look for the exact filename or any file ending with the target_filename
        matching_files = [name for name in namelist if name.endswith(target_filename)]
        
        if not matching_files:
            # Fallback: search for any .xml file in the archive
            xml_files = [name for name in namelist if name.lower().endswith(".xml")]
            if not xml_files:
                raise FileNotFoundError("Could not find any XML files inside the zip archive.")
            target_in_zip = xml_files[0]
            logger.warning(f"Target '{target_filename}' not found. Using '{target_in_zip}' instead.")
        else:
            target_in_zip = matching_files[0]
            
        final_path = os.path.join(dest_dir, target_filename)
        
        # Extract and copy file content directly to final_path
        with z.open(target_in_zip) as source, open(final_path, "wb") as target:
            shutil.copyfileobj(source, target)
            
    logger.info(f"Successfully extracted {target_in_zip} to {final_path}")

def format_cwe_id(raw_id: str) -> str:
    """
    Formats the raw CWE ID to ensure it has the 'CWE-' prefix.
    """
    raw_id = raw_id.strip()
    if raw_id.upper().startswith("CWE-"):
        return raw_id.upper()
    return f"CWE-{raw_id}"

def parse_cwe_hierarchy(xml_path: str) -> list:
    """
    Parses parent-child relationships between Weaknesses in the CWE XML file.
    Returns a list of dicts: [{"parent": "CWE-XX", "child": "CWE-YY"}, ...]
    """
    logger.info(f"Parsing CWE XML from {xml_path}...")
    
    # Parse the XML
    tree = ET.parse(xml_path)
    root = tree.getroot()
    
    # Detect namespace from the root element
    ns_uri = ""
    if root.tag.startswith("{"):
        ns_uri = root.tag.split("}")[0][1:]
        
    ns_map = {"ns": ns_uri} if ns_uri else {}
    if ns_uri:
        logger.info(f"Detected XML Namespace: {ns_uri}")
    else:
        logger.info("No XML Namespace detected.")
        
    # Find all Weakness elements
    if ns_map:
        weaknesses = root.findall(".//ns:Weakness", ns_map)
    else:
        weaknesses = root.findall(".//Weakness")
        
    logger.info(f"Found {len(weaknesses)} Weakness elements in XML.")
    
    relationships = set()  # Store unique (parent, child) tuples to avoid duplicates
    
    for weakness in weaknesses:
        child_id_raw = weakness.attrib.get("ID")
        if not child_id_raw:
            continue
        child_id = format_cwe_id(child_id_raw)
        
        # Find Related_Weakness elements inside the current weakness
        if ns_map:
            related_elements = weakness.findall(".//ns:Related_Weakness", ns_map)
        else:
            related_elements = weakness.findall(".//Related_Weakness")
            
        for rel in related_elements:
            nature = rel.attrib.get("Nature")
            if nature == "ChildOf":
                parent_id_raw = rel.attrib.get("CWE_ID")
                if not parent_id_raw:
                    continue
                parent_id = format_cwe_id(parent_id_raw)
                relationships.add((parent_id, child_id))
                
    # Convert set of unique tuples to list of dicts and sort them for deterministic output
    edges = [{"parent": p, "child": c} for p, c in sorted(relationships)]
    logger.info(f"Extracted {len(edges)} unique parent-child relationships.")
    return edges

def main():
    # Ensure CWE directory exists
    os.makedirs(CWE_DIR, exist_ok=True)
    logger.info(f"Target CWE directory: {CWE_DIR}")
    
    # Check if the XML file exists
    if not os.path.exists(XML_PATH):
        logger.info(f"'{XML_PATH}' not found. Downloading...")
        try:
            download_cwe_zip(ZIP_URL, ZIP_PATH)
            extract_zip(ZIP_PATH, CWE_DIR, "cwec_latest.xml")
        except Exception as e:
            logger.error(f"Failed to prepare CWE XML file: {e}")
            sys.exit(1)
        finally:
            # Clean up the zip file
            if os.path.exists(ZIP_PATH):
                try:
                    os.remove(ZIP_PATH)
                    logger.info(f"Removed temporary ZIP file '{ZIP_PATH}'")
                except Exception as e:
                    logger.warning(f"Could not remove temporary ZIP file: {e}")
    else:
        logger.info(f"CWE XML file already exists at '{XML_PATH}'. Skipping download.")
        
    # Parse hierarchy
    try:
        edges = parse_cwe_hierarchy(XML_PATH)
    except Exception as e:
        logger.error(f"Error parsing CWE hierarchy: {e}")
        sys.exit(1)
        
    # Save output to cwe_graph.json
    try:
        with open(GRAPH_JSON_PATH, "w", encoding="utf-8") as f:
            json.dump(edges, f, indent=2, ensure_ascii=False)
        logger.info(f"Successfully saved graph to '{GRAPH_JSON_PATH}'")
    except Exception as e:
        logger.error(f"Failed to write graph data to file: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
