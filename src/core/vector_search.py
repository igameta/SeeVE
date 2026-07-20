import os
import sqlite3
import random
import json
import contextlib
import numpy as np
from typing import List, Dict, Any
from annoy import AnnoyIndex
from openai import OpenAI

_dim = 1536  # OpenAI text-embedding-3-smallの出力次元数
_AnnoyIndex = None
_CVE_Map = []

def load_index(db_path: str = "data/cache/nvd.db") -> None:
    global _AnnoyIndex, _dim, _CVE_Map
    path_exists = os.path.exists("data/index/cve_index.ann") and os.path.exists("data/index/cve_map.json")
    if _AnnoyIndex is None and path_exists:
        _AnnoyIndex = AnnoyIndex(_dim, 'angular')
        _AnnoyIndex.load("data/index/cve_index.ann")
        with open("data/index/cve_map.json", "r", encoding="utf-8") as f:
            _CVE_Map = json.load(f)
            
    if os.path.exists(db_path):
        with contextlib.closing(sqlite3.connect(db_path)) as conn:
            db_count = conn.execute("SELECT COUNT(*) FROM cve_embeddings").fetchone()[0]
        if _AnnoyIndex is None or db_count > len(_CVE_Map):
            print(f"[load_index] Index is missing or out-of-date (db={db_count}, index={len(_CVE_Map) if _CVE_Map else 0}). Rebuilding...")
            build_cve_index(db_path)

def build_cve_index(db_path: str) -> None:
    """
    ベクトル検索の高速化のためにインデックスを作成する。
    Algorithm: Annoy
    """
    global _dim, _AnnoyIndex, _CVE_Map
    if os.path.exists("data/index/cve_index.ann") and os.path.exists("data/index/cve_map.json"):
        if _AnnoyIndex is None:
            _AnnoyIndex = AnnoyIndex(_dim, 'angular')
            _AnnoyIndex.load("data/index/cve_index.ann")
            with open("data/index/cve_map.json", "r", encoding="utf-8") as f:
                _CVE_Map = json.load(f)
        with contextlib.closing(sqlite3.connect(db_path)) as conn:
            db_count = conn.execute("SELECT COUNT(*) FROM cve_embeddings").fetchone()[0]
        if db_count <= len(_CVE_Map):
            print("[build_cve_index] Index already exists and is up-to-date. Skipping rebuild.")
            return 

    # Release any memory mappings / file locks in the current process
    _AnnoyIndex = None
    _CVE_Map = []
    import gc
    gc.collect()

    print("[build_cve_index] Building Annoy index from database embeddings...")
    index = AnnoyIndex(_dim, 'angular')
    cve_map = []
    
    with contextlib.closing(sqlite3.connect(db_path)) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT cve_id, embedding FROM cve_embeddings")
        for i, (cve_id, embedding_blob) in enumerate(cursor):
            embedding_vector = np.frombuffer(embedding_blob, dtype=np.float32)
            index.add_item(i, embedding_vector)
            cve_map.append(cve_id)
            if i > 0 and i % 50000 == 0:
                print(f"[build_cve_index] Loaded {i} embeddings...")

    print("[build_cve_index] Building Annoy tree (trees=10)...")
    index.build(10)
    
    # Ensure directory exists and use absolute path for saving
    index_dir = os.path.abspath("data/index")
    os.makedirs(index_dir, exist_ok=True)
    ann_path = os.path.join(index_dir, "cve_index.ann")
    map_path = os.path.join(index_dir, "cve_map.json")
    
    # Try deleting the old file first after GC
    if os.path.exists(ann_path):
        try:
            os.remove(ann_path)
        except Exception as e:
            print(f"[build_cve_index] Warning: Could not remove old index file: {e}")
            
    index.save(ann_path)
    _AnnoyIndex = index
    _CVE_Map = cve_map
    with open(map_path, "w", encoding="utf-8") as f:
        json.dump(cve_map, f)
    print("[build_cve_index] Index built and saved successfully.")

_openai_client = None

def _embedding(text: str) -> np.ndarray:
    global _openai_client, _dim
    if not text:
        return np.zeros(_dim, dtype=np.float32)
    if _openai_client is None:
        try:
            from dotenv import load_dotenv
            load_dotenv()
        except ImportError:
            pass
        _openai_client = OpenAI()
    try:
        response = _openai_client.embeddings.create(
            input=[text],
            model="text-embedding-3-small"
        )
        embedding = response.data[0].embedding
        return np.array(embedding, dtype=np.float32)
    except Exception as e:
        print(f"[vector_search] Failed to generate embedding via OpenAI API: {e}")
        return np.zeros(_dim, dtype=np.float32)

def vector_search(db_path: str, query: str, top_n: int = 50) -> List[Dict[str, Any]]:
    """
    input: query(CVE ID)
    """
    global _AnnoyIndex, _CVE_Map, _dim
    load_index(db_path)
    print(f"[vector_search] Executing search for query: '{query}'")
    query_embedded = None
    if not query:
        print("[vector_search] Empty query provided. Returning empty results.")
        return []
    elif query in _CVE_Map:
        print(f"[vector_search] Query matches a known CVE ID: {query}. Retrieving its embedding.")
        with contextlib.closing(sqlite3.connect(db_path)) as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT embedding FROM cve_embeddings WHERE cve_id = ?", (query,))
            result = cursor.fetchone()
        
        if result:
            embedding_blob = result[0]
            query_embedded = np.frombuffer(embedding_blob, dtype=np.float32)
        else:
            print(f"[vector_search] No embedding found for CVE ID: {query}. Returning empty results.")
            return []
    else:
        print(f"[vector_search] Query does not match a known CVE ID. Generating embedding for the query text.")
        from src.util.cve_utils import generate_cve_embedding_text
        desc = generate_cve_embedding_text(query, db_path=db_path)
        if desc is None:
            desc = query
        query_embedded = _embedding(desc)

    ids, dists = _AnnoyIndex.get_nns_by_vector(query_embedded, top_n, include_distances=True)
    results = []
    for i, dist in zip(ids, dists):
        results.append({"cve_id": _CVE_Map[i], "similarity_score": 1.0 - dist}) 
    return results


