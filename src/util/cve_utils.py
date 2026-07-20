"""
CVE Utilities.
Contains reusable helper functions for extracting features, formatting embedding documents,
and generating formatted text representation for CVEs from SQLite.
"""

import os
import sys
import json
import sqlite3
import logging
from urllib.parse import urlparse

# Set up logging
logger = logging.getLogger("CVEUtils")

# Determine project root (relative to src/util)
project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))


def extract_features(raw_json_str: str) -> dict:
    """
    Parses NVD CVE raw JSON to extract structured fields for embeddings.
    """
    if not raw_json_str:
        return {}
    try:
        data = json.loads(raw_json_str)
    except Exception as e:
        logger.debug(f"Failed to parse raw_json: {e}")
        return {}

    # 1. Vendor & Product from CPEs
    vendors = set()
    products = set()

    def walk_nodes(nodes):
        if not isinstance(nodes, list):
            return
        for node in nodes:
            if not isinstance(node, dict):
                continue
            cpe_matches = node.get("cpeMatch", [])
            if isinstance(cpe_matches, list):
                for match in cpe_matches:
                    if not isinstance(match, dict):
                        continue
                    criteria = match.get("criteria")
                    if criteria and criteria.startswith("cpe:"):
                        parts = criteria.split(":")
                        if len(parts) >= 5:
                            vendor = parts[3].replace("_", " ").replace("-", " ")
                            product = parts[4].replace("_", " ").replace("-", " ")
                            if vendor and vendor != "*":
                                vendors.add(vendor)
                            if product and product != "*":
                                products.add(product)
            children = node.get("children", [])
            if children:
                walk_nodes(children)

    walk_nodes(data.get("configurations", []))

    # 2. CWEs (Weaknesses)
    cwes = set()
    weaknesses = data.get("weaknesses", [])
    for w in weaknesses:
        descriptions = w.get("description", [])
        for desc in descriptions:
            val = desc.get("value", "").strip()
            if val and val != "NVD-CWE-Other" and val != "NVD-CWE-noinfo":
                cwes.add(val)

    # 3. CVSS metrics
    metrics = data.get("metrics", {})
    cvss_info = {}
    cvss_data = None
    cvss_version = None

    if "cvssMetricV40" in metrics and metrics["cvssMetricV40"]:
        m = next((x for x in metrics["cvssMetricV40"] if x.get("type") == "Primary"), metrics["cvssMetricV40"][0])
        cvss_data = m.get("cvssData", {})
        cvss_version = "4.0"
    elif "cvssMetricV31" in metrics and metrics["cvssMetricV31"]:
        m = next((x for x in metrics["cvssMetricV31"] if x.get("type") == "Primary"), metrics["cvssMetricV31"][0])
        cvss_data = m.get("cvssData", {})
        cvss_version = "3.1"
    elif "cvssMetricV30" in metrics and metrics["cvssMetricV30"]:
        m = next((x for x in metrics["cvssMetricV30"] if x.get("type") == "Primary"), metrics["cvssMetricV30"][0])
        cvss_data = m.get("cvssData", {})
        cvss_version = "3.0"
    elif "cvssMetricV2" in metrics and metrics["cvssMetricV2"]:
        m = next((x for x in metrics["cvssMetricV2"] if x.get("type") == "Primary"), metrics["cvssMetricV2"][0])
        cvss_data = m.get("cvssData", {})
        cvss_version = "2.0"

    if cvss_data:
        cvss_info["version"] = cvss_version
        cvss_info["baseScore"] = cvss_data.get("baseScore")
        
        severity = cvss_data.get("baseSeverity")
        if not severity and cvss_info["baseScore"] is not None:
            score = cvss_info["baseScore"]
            if score >= 9.0:
                severity = "CRITICAL"
            elif score >= 7.0:
                severity = "HIGH"
            elif score >= 4.0:
                severity = "MEDIUM"
            elif score > 0:
                severity = "LOW"
            else:
                severity = "NONE"
        cvss_info["severity"] = severity

        # Attack Vector
        av = cvss_data.get("attackVector") or cvss_data.get("accessVector")
        if av:
            av_map = {
                "NETWORK": "network",
                "ADJACENT_NETWORK": "adjacent network",
                "ADJACENT": "adjacent network",
                "LOCAL": "local",
                "PHYSICAL": "physical"
            }
            cvss_info["attackVector"] = av_map.get(av.upper(), av.lower())

        # Complexity
        ac = cvss_data.get("attackComplexity") or cvss_data.get("accessComplexity")
        if ac:
            cvss_info["attackComplexity"] = ac.lower() + " complexity"

        # Privileges Required
        pr = cvss_data.get("privilegesRequired")
        if pr:
            pr_map = {"NONE": "no privileges", "LOW": "low privileges", "HIGH": "high privileges"}
            cvss_info["privilegesRequired"] = pr_map.get(pr.upper(), pr.lower())

        # User Interaction
        ui = cvss_data.get("userInteraction")
        if ui:
            ui_map = {"NONE": "no user interaction", "REQUIRED": "requires user interaction"}
            cvss_info["userInteraction"] = ui_map.get(ui.upper(), ui.lower())

    # 4. References & Tags
    has_exploit = False
    has_patch = False
    ref_domains = set()

    for ref in data.get("references", []):
        url = ref.get("url", "")
        if url:
            parsed = urlparse(url)
            if parsed.netloc:
                ref_domains.add(parsed.netloc.replace("www.", ""))
        tags = ref.get("tags", [])
        if tags:
            if any(t.lower() == "exploit" for t in tags):
                has_exploit = True
            if any(t.lower() == "patch" for t in tags):
                has_patch = True

    return {
        "vendors": sorted(list(vendors)),
        "products": sorted(list(products)),
        "cwes": sorted(list(cwes)),
        "cvss": cvss_info,
        "has_exploit": has_exploit,
        "has_patch": has_patch,
        "ref_domains": sorted(list(ref_domains))[:10]
    }


def format_document(cve_id: str, description: str, features: dict) -> str:
    """
    Assembles extracted features into a structured text document.
    """
    doc_lines = []
    doc_lines.append(f"CVE-ID: {cve_id}")
    if description:
        doc_lines.append(f"Description: {description}")

    vendors = features.get("vendors")
    if vendors:
        doc_lines.append(f"Vendor: {', '.join(vendors)}")

    products = features.get("products")
    if products:
        doc_lines.append(f"Product: {', '.join(products)}")

    cwes = features.get("cwes")
    if cwes:
        doc_lines.append(f"Weakness: {', '.join(cwes)}")

    cvss = features.get("cvss", {})
    if cvss:
        cvss_parts = []
        if cvss.get("severity"):
            cvss_parts.append(f"severity: {cvss['severity']}")
        if cvss.get("attackVector"):
            cvss_parts.append(f"attack vector: {cvss['attackVector']}")
        if cvss.get("attackComplexity"):
            cvss_parts.append(cvss["attackComplexity"])
        if cvss.get("privilegesRequired"):
            cvss_parts.append(cvss["privilegesRequired"])
        if cvss.get("userInteraction"):
            cvss_parts.append(cvss["userInteraction"])
        if cvss_parts:
            doc_lines.append(f"Exploit conditions: {', '.join(cvss_parts)}")

    if features.get("has_exploit"):
        doc_lines.append("Has Exploit Reference: Yes")

    if features.get("has_patch"):
        doc_lines.append("Has Patch Reference: Yes")

    ref_domains = features.get("ref_domains")
    if ref_domains:
        doc_lines.append(f"Reference sources: {', '.join(ref_domains)}")

    return "\n".join(doc_lines)


def generate_cve_embedding_text(cve_id: str, db_path: str = None, conn: sqlite3.Connection = None) -> str:
    """
    Fetches the CVE description and raw JSON from the database by CVE ID
    and generates the structured document text used for generating embeddings.
    """
    if not cve_id:
        raise ValueError("cve_id must be a non-empty string.")

    close_conn = False
    if conn is None:
        if db_path is None:
            db_path = os.path.join(project_root, "data/cache/nvd.db")
        if not os.path.exists(db_path):
            raise FileNotFoundError(f"Database not found at {db_path}.")
        conn = sqlite3.connect(db_path)
        close_conn = True

    try:
        cursor = conn.cursor()
        cursor.execute("SELECT description, raw_json FROM cves WHERE cve_id = ?", (cve_id,))
        row = cursor.fetchone()
        if not row:
            return None
        
        description, raw_json = row
        features = extract_features(raw_json)
        doc_text = format_document(cve_id, description, features)
        return doc_text
    finally:
        if close_conn:
            conn.close()
