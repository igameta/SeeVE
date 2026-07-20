# Task Checklist

- [x] Modify `src/batch/fetch_nvd.py`: Ensure WAL mode and Foreign Keys are set on all connections. Implement a clear logging message containing the Python recovery command (with --start-index) if the page fetch loop fails.
- [x] Modify `src/batch/generate_embedding_docs.py`: Stream database rows using cursor.fetchmany(5000), generate the document text, and append/write them to the output JSONL file block-by-block immediately to prevent OOM.
- [x] Modify `src/batch/import_embeddings.py`: Stream the input JSONL file and perform chunked database insertions (using cursor.executemany and conn.commit() every 5000 records) to prevent OOM, ensuring remaining items after the loop are also saved.
- [x] Modify `src/batch/generate_idf.py`: Add an argparse parameter for --max-workers (default: 2) and configure the ThreadPoolExecutor to use this value instead of hardcoding 4.
