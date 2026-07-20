\## 1. プロジェクト概要



本プロジェクトは、CVE番号や製品名を入力として、NVD APIおよびローカルのExploit DBから関連情報を収集し、類似脆弱性の推薦および生成AIを用いた悪用可能性の評価を行うシステムの開発である。

本システムは大学の課題要件を満たすため、外部の検索ライブラリの出力をそのまま利用するのではなく、第2段階の独自スコアリング（再順位付け）ロジックを実装することを中核とする。

プロジェクトおよびパッケージの管理には \*\*`uv`\*\* を使用する。



プロジェクトおよびパッケージの管理には **`uv`** を使用する。



## 2. 技術要件



* **環境管理**: `uv` (Python 3.10以上を指定)
* **主要ライブラリ**: `requests`, `numpy`, `scikit-learn` または `sentence-transformers` (ベクトル化用), `openai` (Embedding用), `google-genai` (生成AI用), `pandas` (データ処理), `python-dotenv` (環境変数読み込み)
  * `sqlite3` は標準ライブラリのため `uv add` 不要。
* **データソース**:
  * NVD API (v2.0)。総CVE件数は本書執筆時点で約36.7万件。件数は`totalResults`フィールドから動的に取得し、ハードコードしない。全件取得を対象とする。
  * Exploit情報: `asrocha/exploitdb-API` (https://github.com/asrocha/exploitdb-API) をHTTP API経由で利用する。本プロジェクトの一部としては組み込まず、**別プロセス・別サービスとして事前に起動しておく外部依存**として扱う。
  * CWEデータ (MITRE公式配布XML: `cwec_latest.xml`)
* **認証情報管理**: NVD APIキー、生成AI APIキーはすべて `.env` に格納し、`python-dotenv` 経由で読み込む。`.env` は `.gitignore` に登録しリポジトリに含めない。



**`.env` 記載項目（例）:**

NVD_API_KEY=...

LLM_API_KEY=...

EXPLOITDB_API_URL=http://127.0.0.1:8080



## 3. プロジェクトディレクトリ構成



```text

vulnerability\_evaluator/

├── .venv/

├── .env

├── .gitignore

├── data/

│   ├── cache/

│   │   └── nvd.db          # SQLite。NVD取得CVEデータの永続化先

│   ├── index/               # 構築済みのベクトルインデックス

│   └── cwe/                 # CWEグラフ構造データ (JSON等)

├── src/

│   ├── batch/

│   │   ├── fetch\_nvd.py

│   │   └── build\_cwe.py

│   ├── api/

│   │   ├── nvd\_client.py

│   │   ├── exploitdb\_client.py  # asrocha/exploitdb-API へのHTTPクライアント

│   │   └── llm\_client.py

│   ├── core/

│   │   ├── vector\_search.py

│   │   └── reranker.py

│   ├── exploitdb\_mgr.py    # exploitdb\_client.pyを用いた検索・関連付け処理

│   └── main.py

├── pyproject.toml

├── uv.lock

└── README.md

```



\*\*前提条件（README追記事項）\*\*: `asrocha/exploitdb-API`を別途 `git clone` し、`python app.py` またはDockerコンテナとして事前に起動しておくこと。本プロジェクトはこのサービスが稼働中であることを前提とする。



\## 4.4. Exploit情報連携 (`src/api/exploitdb\_client.py`, `src/exploitdb\_mgr.py`)



\* \*\*`exploitdb\_client.py`\*\*: `asrocha/exploitdb-API` (`EXPLOITDB\_API\_URL`) へのHTTPクライアントを実装する。以下のエンドポイントをラップする。

&#x20; 1. `GET /search?keyword=...\&limit=...\&platform=...` — キーワードによるexploit検索

&#x20; 2. `GET /ask-ai?edb\_id=...\&keyword=...` — 指定exploitに対するAI生成の説明・対策取得



\* \*\*`exploitdb\_mgr.py`\*\*:

&#x20; \* 本APIにはCVE番号による直接検索エンドポイントが存在しないため、対象CVEのdescriptionおよび製品名・ベンダー名からキーワードを抽出し、`/search`に渡すロジックを実装する。

&#x20; \* 複数件ヒットした場合の絞り込み（プラットフォーム一致、キーワード一致度によるフィルタ）を行う。

&#x20; \* `/ask-ai`から得られる説明文を、4.2節の`llm\_client.py`が生成する構造化出力（アタックサーフェス・ペイロード構造・実行前提条件）とどう統合するかは別途方針を決定する（現時点では両方の出力を保持し、`main.py`側で使い分ける前提とする）。

&#x20; \* サービス未起動時（接続エラー）のハンドリングを実装すること。



\## 4. モジュール別実装要件



\### 4.1. バッチ処理 (`src/batch/`)



\* \*\*`fetch\_nvd.py`\*\*:

  NVD APIから `resultsPerPage=2000` でCVEデータを全件取得し、SQLite (`data/cache/nvd.db`) に保存する。`.env` からAPIキーを読み込み利用する。総件数はレスポンスの `totalResults` を起点に判定し、そのページ数分リクエストを繰り返す。



  \*\*保存スキーマ:\*\*

```sql

  CREATE TABLE cves (

      cve\_id TEXT PRIMARY KEY,

      published TEXT,

      last\_modified TEXT,

      description TEXT,

      raw\_json TEXT   -- NVDレスポンスの原文（llm\_client.py入力・デバッグ用に保持）

  );



  CREATE TABLE cve\_cwe (

      cve\_id TEXT REFERENCES cves(cve\_id),

      cwe\_id TEXT,

      PRIMARY KEY (cve\_id, cwe\_id)

  );



  CREATE TABLE cve\_cvss (

      cve\_id TEXT REFERENCES cves(cve\_id),

      version TEXT,        -- '2.0' / '3.0' / '3.1' / '4.0'

      vector\_string TEXT,

      base\_score REAL,

      av TEXT, ac TEXT, pr TEXT, ui TEXT,  -- バージョンにより存在しない項目はNULL

      PRIMARY KEY (cve\_id, version)

  );



  CREATE INDEX idx\_cve\_cwe\_cwe ON cve\_cwe(cwe\_id);

```



\* \*\*`build\_cwe.py`\*\*:

  MITRE公式配布のCWE XML (`cwec\_latest.xml`) から親子関係を抽出する。CWEは単一の親を持たないノードが存在するため、単純な木構造ではなく、複数親を許容するエッジリスト（有向グラフ）として `data/cwe/` にJSON保存する。



\### 4.2. 外部API連携 (`src/api/`)



\* \*\*`nvd\_client.py`\*\*: `.env` からAPIキーを読み込み、NVD API v2.0へのリクエストを行う。ステータスコード`503`・`504`に対する指数的バックオフを実装すること。

\* \*\*`llm\_client.py`\*\*: エクスプロイトコードやアドバイザリを入力とし、生成AIを用いて「アタックサーフェス」「ペイロードの構造」「実行に必要な前提条件」を抽出するプロンプトを構築する。APIキーは`.env`から読み込む。出力は必ずJSON形式に制限し、パースエラー時は再試行するロジックを含めること。



\### 4.3. 知的処理と独自アルゴリズム (`src/core/`)



本システムの中核要件であるため、以下の2段階評価モデルを厳格に実装すること。



\* \*\*第1段階 (粗選別: `vector\_search.py`)\*\*:

  SQLite (`cves`テーブル) から説明文を読み出しベクトル化、ローカルインデックスに対してベクトル検索（コサイン類似度等）を行い、意味的類似度が高い上位 $N$ 件（例：50件）を抽出する。



\* \*\*第2段階 (精選別: `reranker.py`)\*\*:

  第1段階で抽出された候補に対し、以下の条件に基づく独自の評価関数を適用し、最終順位を再計算する。重要度の重み付けは `CWE ≧ キーワード ＞ CVSS` とする。

  1. \*\*CWE階層の考慮\*\*: `cve\_cwe`テーブルとCWEグラフ構造を参照し、CWEが完全一致する場合に加え、同一の親カテゴリに属する場合も距離に応じて加点する。

  2. \*\*キーワードマッチング\*\*: 製品名やベンダー名をトークン単位に分割して積集合を取り、部分一致による誤検知を排除した上で加点する。

  3. \*\*CVSSメトリクス比較\*\*: `cve\_cvss`テーブルを参照し、2つのCVE間で共通して存在するメトリクスのみを抽出し、一致する場合に加点する。



\### 4.4. Exploit DB連携 (`src/exploitdb\_mgr.py`)



\* システム起動時に `data/exploitdb/` ディレクトリ上で `git pull` を実行する。

\* `files\_exploits.csv` 等のメタデータをパースし、指定されたCVE番号に関連するエクスプロイトコードのパスを特定し、ファイル内容を読み込む処理を実装する。CVE番号の記載揺れ（カンマ区切り等）を考慮した例外処理を含めること。



\## 5. 実行および開発指示



1\. プロジェクトは `uv run <スクリプト名>` の形式で実行可能な構造にすること。

2\. テストコードの実装は今回のスコープ外とする。

3\. 必要な依存パッケージは、コードの実装方針（`sentence-transformers` を使うか `scikit-learn` を使うか等）に応じて適宜インポート文を示し、`uv add` コマンドの形式で指示すること。

4\. まずはデータ構造を定義するスクリプト（`src/batch/build\_cwe.py` および `src/batch/fetch\_nvd.py`）から実装を開始し、コードを出力してください。

