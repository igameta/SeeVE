import os
import json
import sqlite3
from collections import deque
from typing import List, Dict, Any

from src.core.text import tokenize_text, calculate_similarity

_CWE_UNDIRECTED_GRAPH = None

def _load_cwe_graph(cwe_graph_path: str) -> Dict[str, List[str]]:
    global _CWE_UNDIRECTED_GRAPH
    if _CWE_UNDIRECTED_GRAPH is not None:
        return _CWE_UNDIRECTED_GRAPH
    
    graph = {}
    if not os.path.exists(cwe_graph_path):
        _CWE_UNDIRECTED_GRAPH = graph
        return graph
        
    try:
        with open(cwe_graph_path, "r", encoding="utf-8") as f:
            edges = json.load(f)
        for edge in edges:
            p = edge.get("parent")
            c = edge.get("child")
            if p and c:
                p_formatted = p.strip().upper()
                c_formatted = c.strip().upper()
                graph.setdefault(p_formatted, []).append(c_formatted)
                graph.setdefault(c_formatted, []).append(p_formatted)
    except Exception as e:
        print(f"[reranker] Error loading CWE graph: {e}")
        
    _CWE_UNDIRECTED_GRAPH = graph
    return graph

def _calculate_cwe_score(query_cwes: set, candidate_cve_id: str, cwe_graph_path: str, conn: sqlite3.Connection) -> float:
    if not query_cwes:
        return 0.0

    cursor = conn.cursor()
    cursor.execute("SELECT cwe_id FROM cve_cwe WHERE cve_id = ?", (candidate_cve_id,))
    candidate_cwes = {row[0].strip().upper() for row in cursor.fetchall() if row[0]}
    
    if not candidate_cwes:
        return 0.0
        
    if query_cwes.intersection(candidate_cwes):
        return 1.0
        
    graph = _load_cwe_graph(cwe_graph_path)
    if not graph:
        return 0.0
        
    queue = deque([(node, 0) for node in query_cwes])
    visited = set(query_cwes)
    min_dist = None
    max_search_dist = 4
    
    while queue:
        curr, dist = queue.popleft()
        
        if curr in candidate_cwes:
            min_dist = dist
            break
            
        if dist >= max_search_dist:
            continue
            
        for neighbor in graph.get(curr, []):
            if neighbor not in visited:
                visited.add(neighbor)
                queue.append((neighbor, dist + 1))
                
    if min_dist is None:
        return 0.0
    elif min_dist == 1:
        return 0.75
    elif min_dist == 2:
        return 0.50
    elif min_dist == 3:
        return 0.25
    elif min_dist == 4:
        return 0.15
        
    return 0.0

def _calculate_keyword_score(query_vendor_tokens: set, query_product_tokens: set, q_desc: str, candidate_cve_id: str, conn: sqlite3.Connection) -> float:
    cursor = conn.cursor()
    
    cursor.execute("SELECT vendor, product FROM cve_cpes WHERE cve_id = ?", (candidate_cve_id,))
    candidate_cpes = cursor.fetchall()
    
    candidate_vendor_tokens = set()
    candidate_product_tokens = set()
    for vendor, product in candidate_cpes:
        if vendor:
            candidate_vendor_tokens.update(tokenize_text(vendor))
        if product:
            candidate_product_tokens.update(tokenize_text(product))
            
    vendor_match = bool(query_vendor_tokens.intersection(candidate_vendor_tokens))
    product_match = bool(query_product_tokens.intersection(candidate_product_tokens))
    
    if (query_vendor_tokens or query_product_tokens) and (candidate_vendor_tokens or candidate_product_tokens):
        if product_match:
            if vendor_match:
                return 1.0
            else:
                return 0.7
        elif vendor_match:
            return 0.3
        return 0.0
        
    cursor.execute("SELECT description FROM cves WHERE cve_id = ?", (candidate_cve_id,))
    c_desc_row = cursor.fetchone()
    c_desc = c_desc_row[0] if c_desc_row else ""
    
    if q_desc and c_desc:
        sim = calculate_similarity(q_desc, c_desc)
        if sim >= 0.3:
            return 0.15
            
    return 0.0

def _calculate_cvss_score(query_cvss: dict, candidate_cve_id: str, conn: sqlite3.Connection) -> float:
    if not query_cvss:
        return 0.0

    cursor = conn.cursor()
    cursor.execute("SELECT version, av, ac, pr, ui FROM cve_cvss WHERE cve_id = ?", (candidate_cve_id,))
    candidate_cvss = {row[0]: row[1:] for row in cursor.fetchall() if row[0]}
    
    version_order = ["3.1", "3.0", "4.0", "2.0"]
    common_version = None
    for v in version_order:
        if v in query_cvss and v in candidate_cvss:
            common_version = v
            break
    if not common_version:
        matching_versions = set(query_cvss.keys()).intersection(candidate_cvss.keys())
        if matching_versions:
            common_version = list(matching_versions)[0]
            
    if not common_version:
        return 0.0
        
    q_metrics = query_cvss[common_version]
    c_metrics = candidate_cvss[common_version]
    
    common_count = 0
    match_count = 0
    for q_val, c_val in zip(q_metrics, c_metrics):
        if q_val and c_val:
            common_count += 1
            if q_val.strip().upper() == c_val.strip().upper():
                match_count += 1
                
    if common_count > 0:
        return match_count / common_count
        
    return 0.0

def rerank(candidates: List[Dict[str, Any]], query_cve_id: str, cwe_graph_path: str, db_path: str) -> List[Dict[str, Any]]:
    print(f"[reranker] Re-ranking {len(candidates)} candidates for query_cve_id={query_cve_id} using database and CWE graph.")
    
    w_vector = 0.60
    w_cwe = 0.20
    w_keyword = 0.15
    w_cvss = 0.05
    
    conn = None
    if os.path.exists(db_path):
        try:
            conn = sqlite3.connect(db_path)
        except sqlite3.Error as e:
            print(f"[reranker] Failed to connect to database: {e}")
            
    try:
        query_cwes = set()
        query_vendor_tokens = set()
        query_product_tokens = set()
        q_desc = ""
        query_cvss = {}

        if conn:
            cursor = conn.cursor()
            cursor.execute("SELECT cwe_id FROM cve_cwe WHERE cve_id = ?", (query_cve_id,))
            query_cwes = {row[0].strip().upper() for row in cursor.fetchall() if row[0]}

            cursor.execute("SELECT vendor, product FROM cve_cpes WHERE cve_id = ?", (query_cve_id,))
            for vendor, product in cursor.fetchall():
                if vendor:
                    query_vendor_tokens.update(tokenize_text(vendor))
                if product:
                    query_product_tokens.update(tokenize_text(product))

            cursor.execute("SELECT description FROM cves WHERE cve_id = ?", (query_cve_id,))
            row = cursor.fetchone()
            if row:
                q_desc = row[0] or ""

            cursor.execute("SELECT version, av, ac, pr, ui FROM cve_cvss WHERE cve_id = ?", (query_cve_id,))
            query_cvss = {row[0]: row[1:] for row in cursor.fetchall() if row[0]}

        updated_candidates = []
        
        for candidate in candidates:
            cve_id = candidate["cve_id"]
            original_score = candidate["similarity_score"]
            
            cwe_score = 0.0
            keyword_score = 0.0
            cvss_score = 0.0
            
            if conn:
                try:
                    cwe_score = _calculate_cwe_score(query_cwes, cve_id, cwe_graph_path, conn)
                    keyword_score = _calculate_keyword_score(query_vendor_tokens, query_product_tokens, q_desc, cve_id, conn)
                    cvss_score = _calculate_cvss_score(query_cvss, cve_id, conn)
                except Exception as e:
                    print(f"[reranker] Error evaluating scores for {cve_id}: {e}")
                    
            normalized_original = (original_score + 1.0) / 2.0
            normalized_original = max(0.0, min(1.0, normalized_original))
            
            new_score = (
                normalized_original * w_vector +
                cwe_score * w_cwe +
                keyword_score * w_keyword +
                cvss_score * w_cvss
            )
            
            updated_candidates.append({
                **candidate,
                "similarity_score": round(new_score, 4),
                "rerank_details": {
                    "vector_score": round(original_score, 4),
                    "vector_contribution": round(normalized_original * w_vector, 4),
                    "cwe_score": round(cwe_score, 4),
                    "cwe_contribution": round(cwe_score * w_cwe, 4),
                    "keyword_score": round(keyword_score, 4),
                    "keyword_contribution": round(keyword_score * w_keyword, 4),
                    "cvss_score": round(cvss_score, 4),
                    "cvss_contribution": round(cvss_score * w_cvss, 4)
                }
            })
            
        updated_candidates.sort(key=lambda x: x["similarity_score"], reverse=True)
        print(f"[reranker] Completed reranking of {len(updated_candidates)} candidates.")
        return updated_candidates
    finally:
        if conn:
            conn.close()


