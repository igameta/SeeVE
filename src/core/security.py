import re

def normalize_cve_id(cve_id: str) -> str:
    """
    Normalizes variations of CVE IDs to the standard format CVE-YYYY-NNNN.
    E.g., cve-2020-1234, 2020_1234, CVE_2020_1234 -> CVE-2020-1234.
    """
    if not cve_id:
        return ""
    # Extract the YYYY and digits from variations
    match = re.search(r'(?:CVE[-_])?(\d{4})[-_](\d+)', cve_id, re.IGNORECASE)
    if match:
        return f"CVE-{match.group(1)}-{match.group(2)}"
    return cve_id.upper().strip()


def platform_matches(exploit_platform: str, target_platform: str) -> bool:
    """
    Checks if the exploit platform matches the target platform.
    Handles general categories like 'multiple' or 'hardware' dynamically.
    """
    if not target_platform:
        return True
    if not exploit_platform:
        return False
    ep = exploit_platform.lower().strip()
    tp = target_platform.lower().strip()
    if tp in ep or ep in tp:
        return True
    if ep in ("multiple", "hardware", "xml") or tp in ("multiple", "hardware", "xml"):
        return True
    return False


def extract_platform_type_from_path(file_path: str):
    """
    Extracts platform and type from exploit file paths.
    """
    if not file_path:
        return None, None
    normalized_path = file_path.replace("\\", "/").strip().lstrip("./")
    parts = [p for p in normalized_path.split("/") if p]
    if parts and parts[0] == "exploits":
        parts = parts[1:]
    if parts and parts[0] == "platforms":
        parts = parts[1:]
    if len(parts) >= 2:
        return parts[0], parts[1]
    return None, None
