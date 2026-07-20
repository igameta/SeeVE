import os
import re
import json
import logging
import math
from collections import Counter
from typing import Optional, List, Dict

logger = logging.getLogger("TextCore")

def tokenize_text(text: str, min_len: int = 2) -> List[str]:
    """
    Splits text into lowercase alphanumeric word tokens and filters out digits and short words.
    """
    if not text:
        return []
    words = re.findall(r'[a-zA-Z0-9]+', text.lower())
    return [w for w in words if len(w) >= min_len and not w.isdigit()]


def calculate_similarity(text1: str, text2: str) -> float:
    """
    Calculates word Jaccard similarity score between two texts.
    Useful for filtering and scoring exploit candidates.
    """
    if not text1 or not text2:
        return 0.0
    words1 = set(tokenize_text(text1, min_len=2))
    words2 = set(tokenize_text(text2, min_len=2))
    
    stopwords = {'the', 'a', 'an', 'in', 'of', 'to', 'for', 'with', 'on', 'by', 'at', 'is', 'was', 'were', 'be', 'and', 'or'}
    words1 = words1 - stopwords
    words2 = words2 - stopwords
    
    if not words1 or not words2:
        return 0.0
    intersection = words1.intersection(words2)
    union = words1.union(words2)
    return len(intersection) / len(union)


def calculate_idf(documents: List[str]) -> Dict[str, float]:
    """
    Fits and calculates Inverse Document Frequency (IDF) weights for words in the documents list.
    Formula: idf = log(1.0 + N / (1.0 + df))
    """
    df = Counter()
    for desc in documents:
        words = set(tokenize_text(desc, min_len=2))
        df.update(words)
    idf = {word: math.log(1.0 + len(documents) / (1.0 + count)) for word, count in df.items()}
    return idf

idf_dict = None
def extract_keywords(description: str, vendor: Optional[str] = None, product: Optional[str] = None) -> List[str]:
    """
    Extracts meaningful keywords from the description, vendor, and product.
    Filters out common English stopwords and returns a list of candidate search keywords.
    If data/cve_idf.json is found, logs a message and executes a TF-IDF stub extraction.
    """
    # Load TF-IDF dict
    global idf_dict
    idf_path = os.path.join("data", "cve_idf.json")
    if idf_dict is None and os.path.exists(idf_path):
        try:
            with open(idf_path, "r", encoding="utf-8") as f:
                idf_dict = json.load(f)
        except Exception as e:
            logger.error(f"[extract_keywords] Failed to load TF-IDF dictionary from {idf_path}: {e}")
            idf_dict = None

    if idf_dict and description:
        logger.info("[extract_keywords] TF-IDF dictionary found. Using TF-IDF based keyword extraction.")

        keywords = []
        seen = set()
        if product:
            keywords.append(product.strip())
            seen.add(product.strip().lower())
        if vendor:
            keywords.append(vendor.strip())
            seen.add(vendor.strip().lower())

        # Use min_len=3 to align with standard keyword length criteria
        words = tokenize_text(description, min_len=3)
        counter = Counter(words)
        scores = []
        for word, cnt in counter.items():
            idf = idf_dict.get(word, 0.0)
            if idf < 2.0 or word in seen : # Filter out common words and already added
                continue
            score = cnt * idf
            scores.append((word, score))
        scores.sort(key=lambda x: x[1], reverse=True)

        keywords.extend([word for word, _ in scores[:10]])
        return keywords
    else:
        logger.info("[extract_keywords] TF-IDF dictionary not found. Falling back to legacy stopword-filtering keywords list.")
        keywords = []
        
        # If product or vendor are supplied, add them first
        if vendor and product:
            keywords.append(f"{vendor} {product}".strip())
        if product:
            keywords.append(product.strip())
        if vendor:
            keywords.append(vendor.strip())
            
        # Process description to extract technical terms
        if description:
            # Regex to find word tokens
            words = re.findall(r'[a-zA-Z0-9]+', description)
            stopwords = {
                'the', 'a', 'an', 'in', 'of', 'to', 'for', 'with', 'on', 'by', 'at', 'is', 'was', 'were', 'be',
                'been', 'being', 'have', 'has', 'had', 'do', 'does', 'did', 'but', 'or', 'and', 'if', 'then',
                'else', 'could', 'would', 'should', 'can', 'may', 'might', 'must', 'allow', 'allows', 'allowed',
                'remote', 'attacker', 'vulnerability', 'vulnerabilities', 'execute', 'arbitrary', 'code',
                'execution', 'vulnerable', 'via', 'through', 'using', 'due', 'exists', 'issue', 'exploit',
                'exploits', 'security', 'information', 'system', 'systems', 'user', 'users', 'local',
                'authenticated', 'unauthenticated', 'affect', 'affects', 'affected', 'which', 'that', 'this',
                'cve', 'contains', 'contain', 'associated'
            }
            candidate_words = []
            for word in words:
                word_lower = word.lower()
                if len(word_lower) > 2 and word_lower not in stopwords and not word_lower.isdigit():
                    candidate_words.append(word)
                    
            # Keep unique keywords while preserving order
            seen = set()
            for w in candidate_words:
                w_lower = w.lower()
                if w_lower not in seen:
                    seen.add(w_lower)
                    keywords.append(w)
                    
        return keywords
