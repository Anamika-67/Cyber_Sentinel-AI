# CyberSentinel AI

CyberSentinel AI is a locally hosted, defensive cybersecurity detection web application built as a final-year BCA university project. It integrates four genuine machine-learning and deep-learning detection modules, persistent local SQLite storage with complete scan history, and an interactive database-driven Knowledge Graph — running completely offline on CPU after initial setup.

---

## 1. Problem Statement

Everyday internet users, students, and small organizations routinely encounter deceptive phishing messages, AI-generated synthetic images, malicious URLs, and spoofed emails. Many existing detection tools either depend on paid cloud APIs, upload private user data to third-party servers, or provide opaque verdicts without explaining the underlying indicators. CyberSentinel AI addresses this by delivering a transparent, locally hosted, CPU-compatible defensive analysis platform where all scans, files, and reports remain strictly on the user's machine.

---

## 2. Project Objectives

- Provide exactly **four functional, defensive cybersecurity detection modules**:
  1. **Phishing Detection** (message/text classification)
  2. **Deepfake Detection** (real photograph vs. AI-generated image classification)
  3. **URL Scanner** (static lexical and ML analysis without visiting links)
  4. **Email Analyzer** (RFC 822 header, authentication observation, link, attachment, and content analysis)
- Achieve at least **88% accuracy** on independent test datasets for every module using genuine publicly available datasets and models.
- Store all user accounts, scan history, uploaded files (BLOBs), extracted features, analysis reports, and evaluation metrics persistently in **SQLite**.
- Visualize actual stored scan relationships through a clean, interactive **Knowledge Graph** powered by **Cytoscape.js**.
- Operate **locally and offline** after initial setup with zero paid external APIs, zero cloud dependencies, and zero offensive cybersecurity operations.

---

## 3. Four Detection Modules

### Module 1 — Phishing Detection (`backend/detectors/phishing.py`)
- **Input:** Suspicious message or text + optional sender information.
- **Algorithm:** Text normalization + TF-IDF `(1, 2)` n-gram vectorization + **Calibrated Linear SVM (`C=1.0`)**, selected via validation comparison against Logistic Regression, Multinomial Naive Bayes, and Complement Naive Bayes.
- **Supporting Indicators:** Urgency/coercion patterns, credential-request phrases, suspicious phishing keywords, embedded URLs (HTTP, raw IP, commonly abused TLDs), and sender patterns.
- **Scoring Policy:** `model_score` (`0.00–1.00`) is the classifier's predicted phishing probability. `risk_score` (`0–100`) scales the model probability (`model_score * 82`) plus a bounded heuristic adjustment (up to `+18`). Very short ambiguous inputs near the decision boundary return `Uncertain`.

### Module 2 — Deepfake Detection (`backend/detectors/deepfake.py`)
- **Scope:** Real photograph vs. AI-generated image classification for **JPG, JPEG, and PNG** images (configurable max size: **5 MB**). Does not claim video deepfake, audio deepfake, or all facial manipulation detection.
- **Model:** Pre-trained `Ateeqq/ai-vs-human-image-detector` (`SiglipForImageClassification`, **Apache-2.0** license), downloaded once during setup and loaded locally on CPU (`local_files_only=True`).
- **Genuine Metadata Extraction:** Extracts available EXIF fields (camera make/model, capture date/time, software, ISO, exposure time, aperture, focal length, orientation, compression), ICC color profile, XMP creator tool, image format, dimensions, and file size. Displays `Unavailable` when missing and strips GPS coordinates (`EXIF tag 34853`) from ordinary reports.
- **Supporting Forensic Observations:** JPEG Error Level Analysis (ELA — marked not applicable for PNG), Laplacian & residual noise statistics, grayscale pixel intensity distribution, RGB channel statistics & correlations, Sobel gradient texture, 2D FFT high/low frequency energy ratio, JPEG quantization observations, and SHA-256 hash. Forensics are strictly supporting observations and never override the neural network.
- **Scoring Policy:** `model_score` is the neural network's AI-generated probability (`0.00–1.00`). Scores in `[0.40, 0.60]` are reported as `Uncertain`.

### Module 3 — URL Scanner (`backend/detectors/url_scanner.py`)
- **Input:** Website URL (purely static analysis — never opens, visits, crawls, resolves DNS, or downloads content).
- **Algorithm:** `FeatureUnion` combining **34 static lexical/structural features** (URL/hostname/path/query length, subdomain depth, IPv4/hex host detection, `@` redirect symbol, punycode `xn--`, suspicious TLDs, brand-in-subdomain check, URL percent-encoding, query parameter count, Shannon entropy, suspicious keyword count, HTTPS/HTTP flags) + character `(3, 5)` n-gram TF-IDF fed into **Calibrated Linear SVM (`C=1.0`)**, selected via validation comparison against Random Forest and Logistic Regression.
- **Policy:** HTTPS is explicitly documented as transport encryption only and is never treated as proof that a website is safe.

### Module 4 — Email Analyzer (`backend/detectors/email_analyzer.py`)
- **Input:** Pasted email headers + content or uploaded `.eml` file (max 2 MB).
- **Processing:** Parsed via Python's built-in `email` library. Reuses the Phishing Detection ML model on subject + body and the static URL Scanner on up to 8 unique embedded URLs. Inspects `From`, `Subject`, `Reply-To`, and `Return-Path` domain inconsistencies, display-name spoofing cues, declared attachment names/MIME types (flagging risky extensions without ever executing them), and **reported** SPF/DKIM/DMARC header observations.
- **Safety:** Never executes attachments, never renders active HTML, never fetches remote images, and clearly distinguishes *reported* authentication headers from live DNS/cryptographic verification.

---

## 4. Detection Policy & Risk Thresholds

Application-level risk bands (documented separately from raw ML/DL `model_score`):

| Risk Score Range | Risk Level | Meaning |
| --- | --- | --- |
| `0 – 34` | **Low detected risk** | Minimal threat cues detected (does not guarantee safety) |
| `35 – 64` | **Suspicious** | Moderate risk signals requiring independent verification |
| `65 – 100` | **High risk** | Strong threat indicators detected by model and static/content rules |
| Borderline / Insufficient | **Uncertain** | Evidence is insufficient or near the decision boundary |

---

## 5. Technology Stack

- **Frontend:** HTML5, CSS3, Vanilla JavaScript, local Chart.js v4.4.7 (MIT), local Cytoscape.js v3.30.4 (MIT)
- **Backend:** Python 3.13 (compatible with Python 3.11–3.13), FastAPI, Uvicorn, REST API
- **Machine Learning:** Scikit-learn, TF-IDF, Linear SVM (`CalibratedClassifierCV`), Logistic Regression, Random Forest, Naive Bayes, Joblib
- **Deep Learning & Computer Vision:** PyTorch (CPU), Hugging Face Transformers, SigLIP (`Ateeqq/ai-vs-human-image-detector`), OpenCV (`opencv-python-headless`), Pillow, NumPy
- **Database:** SQLite (`sqlite3`, WAL mode, foreign keys enforced)
- **Authentication & Security:** Argon2 (`argon2-cffi`), JWT (`PyJWT`), sliding-window rate limiting, magic-byte file signature verification
- **Testing:** Pytest + FastAPI TestClient

---

## 6. System Architecture

```text
+-----------------------------------------------------------------------+
|  Browser Frontend (HTML5 / CSS3 / Vanilla JS + Local Chart.js & Cy.js)|
|  index.html | auth.html | app.html (Dashboard, 4 Scanners, History,   |
|  Knowledge Graph, User Profile)                                       |
+----------------------------------+------------------------------------+
                                   | Local HTTP REST API (/api/*)
                                   v
+-----------------------------------------------------------------------+
|  FastAPI + Uvicorn Local Server (http://127.0.0.1:8000)               |
|  - Argon2 + JWT Auth Middleware & Sliding-Window Rate Limiter         |
|  - Strict Input & File-Signature Validation (Magic Bytes, Size Limit) |
+---------+------------------------+-------------------------+----------+
          |                        |                         |
          v                        v                         v
+-------------------+   +---------------------+   +---------------------+
| 4 Local Detectors |   | Knowledge Graph     |   | SQLite Persistence  |
| - Phishing (SVM)  |   | Generator           |   | backend/data/       |
| - Deepfake (SigLIP|   | (5-tier SQLite      |   | cybersentinel.db    |
|   + EXIF + OpenCV)|   |  Nodes & Edges)     |   | - users             |
| - URL (Static SVM)|   +---------------------+   | - scan_history      |
| - Email Pipeline  |                             | - scan_inputs (BLOB)|
+-------------------+                             | - scan_results      |
                                                  | - model_metrics     |
                                                  +---------------------+
```

---

## 7. SQLite Database Schema

Database path: `backend/data/cybersentinel.db` (WAL mode, `PRAGMA foreign_keys = ON`, parameterized queries, single-transaction writes per scan).

1. **`users`**: `user_id` (PK), `name`, `email` (UNIQUE), `password_hash` (Argon2), `created_at`
2. **`scan_history`**: `scan_id` (PK), `user_id` (FK → `users`), `module_type`, `verdict`, `risk_score`, `model_score`, `risk_level`, `analysis_status`, `scan_date`
3. **`scan_inputs`**: `input_id` (PK), `scan_id` (FK → `scan_history`, UNIQUE), `original_filename`, `file_type`, `file_size`, `file_data` (BLOB), `text_content`, `file_hash` (SHA-256)
4. **`scan_results`**: `result_id` (PK), `scan_id` (FK → `scan_history`, UNIQUE), `metadata` (JSON), `extracted_features` (JSON), `detected_indicators` (JSON), `analysis_report` (JSON), `model_name`, `model_version`, `analysis_duration`
5. **`model_metrics`**: `metric_id` (PK), `module_type`, `model_name`, `model_version`, `dataset_name`, `dataset_source`, `accuracy`, `precision`, `recall`, `f1_score`, `false_positive_rate`, `false_negative_rate`, `confusion_matrix` (JSON), `evaluation_date`

---

## 8. Knowledge Graph Architecture

`GET /api/graph` dynamically builds a 5-tier hierarchical graph exclusively from the authenticated user's completed SQLite scan records:

- **Tier 1 (Top):** Scan record (`Scan #id`)
- **Tier 2:** Detection module (Blue) — `Scan → analyzed by → Detection module`
- **Tier 3:** Input type (Gray) & Risk level (Green / Orange / Red / Neutral gray) — `Scan → contains → Input type`, `Scan → classified as → Risk level`
- **Tier 4:** Normalized detected indicators (Purple) — `Scan → identified → Detected indicator` (shared indicators genuinely link multiple scans without inferring attacker attribution)
- **Tier 5 (Bottom):** Analysis report (Teal) — `Scan → generated → Analysis report` (clicking opens the stored report modal)

Private email content, uploaded image bytes, and user credentials are never placed inside graph nodes.

---

## 9. Project Folder Structure

```text
CyberSentinel_project/
├── index.html                  # Landing page
├── auth.html                   # Login & Registration page
├── app.html                    # Authenticated detection console
├── css/                        # Dark-theme stylesheets
├── js/                         # Vanilla JS (api, scanners, history, graph, dashboard, router)
├── assets/vendor/              # Local offline Chart.js & Cytoscape.js + MIT licenses
├── backend/
│   ├── main.py                 # FastAPI app, REST endpoints, safe static serving
│   ├── config.py               # Environment settings & thresholds
│   ├── database.py             # SQLite schema, transactions, queries
│   ├── security.py             # Argon2, JWT, rate limiter, file-signature validator
│   ├── auth.py                 # Registration, login, JWT dependency
│   ├── graph.py                # Database-driven Knowledge Graph builder
│   ├── detectors/
│   │   ├── common.py           # Shared risk policy & text indicator extractors
│   │   ├── phishing.py         # Module 1: Phishing Detection
│   │   ├── deepfake.py         # Module 2: Deepfake Image Detection + EXIF + Forensics
│   │   ├── url_scanner.py      # Module 3: Static URL Scanner
│   │   └── email_analyzer.py   # Module 4: Email Analyzer
│   ├── data/cybersentinel.db   # Persistent SQLite database (auto-initialized)
│   ├── models/                 # Serialized Joblib models & local offline SigLIP weights
│   ├── training/               # Reproducible training & independent evaluation scripts
│   └── tests/                  # Automated Pytest suite
├── backups/                    # SQLite online backup files
├── backup.py                   # SQLite backup & restore utility
├── requirements.txt            # Python package dependencies
├── .env.example                # Environment variable template
├── setup.bat                   # Windows one-step setup script
├── run.bat                     # Windows local server startup script
├── README.md
└── IMPLEMENTATION_REPORT.md
```

---

## 10. Models, Datasets & Actual Evaluation Metrics

All metrics below were measured on independent held-out test datasets and recorded in SQLite (`model_metrics`). No accuracy figures are hardcoded.

| Module | Model & Version | Public Dataset Source | Test Size | Accuracy | Precision | Recall | F1-Score | FPR | FNR | Coverage |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Phishing Detection** | TF-IDF + Calibrated Linear SVM (`C=1.0`), `v1.0.0` | `zefang-liu/phishing-email-dataset` (70/15/15 split) | 2,627 | **98.59%** | 98.16% | 98.06% | 98.11% | 1.09% | 1.94% | 99.73% |
| **Deepfake Detection** | `Ateeqq/ai-vs-human-image-detector` (SigLIP, Apache-2.0), `60e824069169` | `Parveshiiii/AI-vs-Real` (balanced photos) | 200 | **93.00%** | 89.81% | 97.00% | 93.27% | 11.00% | 3.00% | 99.50% |
| **URL Scanner** | Calibrated Linear SVM (34 Lexical + Char TF-IDF, `C=1.0`), `v1.0.0` | `pirocheto/phishing-url` (70/15/15 split) | 1,715 | **94.46%** | 95.79% | 93.00% | 94.38% | 4.08% | 7.00% | 98.43% |
| **Email Analyzer** | Email Pipeline (Phishing SVM + Static URL SVM), `v1.0.0` | `JinqiangDing/seven-phishing-email-datasets` (deduplicated) | 1,000 | **91.80%** | 93.54% | 89.80% | 91.63% | 6.20% | 10.20% | 100.00% |

---

## 11. REST API Endpoints

| Category | Method & Path | Auth Required | Purpose |
| --- | --- | :---: | --- |
| Auth | `POST /api/auth/register` | No | Create user account (Argon2) & issue JWT |
| Auth | `POST /api/auth/login` | No | Verify credentials & issue JWT |
| Auth | `GET /api/auth/me` | Yes | Return authenticated user profile & scan summary |
| Detection | `POST /api/scan/phishing` | Yes | Analyze message text & store report |
| Detection | `POST /api/scan/deepfake` | Yes | Analyze uploaded JPG/PNG image & store BLOB + report |
| Detection | `POST /api/scan/url` | Yes | Static URL analysis & store report |
| Detection | `POST /api/scan/email` | Yes | Analyze pasted headers/body or `.eml` upload |
| History | `GET /api/history` | Yes | List, search, and filter user's scan history |
| History | `GET /api/history/{scan_id}` | Yes | Reopen complete stored report (no model re-run) |
| History | `GET /api/history/{scan_id}/file` | Yes | Preview or download original stored file |
| History | `DELETE /api/history/{scan_id}` | Yes | Permanently delete owned scan record |
| Insights | `GET /api/dashboard` | Yes | Real SQLite KPIs, module counts & recent scans |
| Insights | `GET /api/graph` | Yes | Database-driven Knowledge Graph nodes & edges |
| Insights | `GET /api/models/metrics` | No | Latest evaluated model metrics from SQLite |
| System | `GET /api/health` | No | Server & SQLite health check |
| System | `GET /api/models/status` | No | Readiness & metadata for all four models |

---

## 12. Installation, Running & Database Backup (Windows)

### First-Time Setup
```bat
setup.bat
```
This checks Python, creates `.venv`, installs CPU-compatible dependencies, initializes `backend/data/cybersentinel.db`, and prepares the models locally.

### Starting the Local Server
```bat
run.bat
```
Open in your browser:
- **Website:** `http://127.0.0.1:8000/`
- **Interactive API Docs (Swagger):** `http://127.0.0.1:8000/docs`
- **Health Check:** `http://127.0.0.1:8000/api/health`

### Running Automated Tests (Offline)
```bat
.venv\Scripts\pytest.exe -v backend/tests/test_cybersentinel.py
```

### Database Backup & Restoration
```bat
:: Create a consistent online SQLite backup inside backups/
.venv\Scripts\python.exe backup.py

:: Restore from a specific backup file (stop the server first)
.venv\Scripts\python.exe backup.py --restore backups\cybersentinel_backup_YYYYMMDD_HHMMSS.db
```

---

## 13. Security & Privacy Notes

- **Argon2id** password hashing and **HS256 JWT** tokens with expiration (`JWT_EXPIRE_MINUTES`).
- Sliding-window rate limiting on `/api/auth/login` and `/api/auth/register`.
- Strict magic-byte validation (JPEG/PNG), file size caps, and Pillow pixel decompression-bomb limits.
- Parameterized SQL queries, HTML escaping in the frontend to prevent XSS, and strict record-ownership checks on all user endpoints.
- Internal directories (`backend/`, `.env`, `backups/`, `*.db`) are never exposed via HTTP routes.
- **Privacy Notice:** Local SQLite storage is **not encrypted at rest by default**, and previously created backups in `backups/` may retain scan records that were later deleted from the active database.

---

## 14. Limitations & Future Scope

- **Limitations:**
  - Deepfake Detection evaluates still photographs (JPG/JPEG/PNG) only; accuracy may drop on non-photographic art, heavy screenshots, or novel unseen generative models.
  - Email authentication checks report upstream header fields (`Authentication-Results` / `Received-SPF`) and do not perform live DNS or DKIM cryptographic verification because the app runs offline.
  - URL Scanner performs purely static lexical analysis and cannot inspect dynamically loaded page content or redirects.
- **Future Scope:**
  - Optional encrypted SQLite storage (e.g., SQLCipher) and automated backup rotation.
  - Dedicated video/audio deepfake detection pipelines with separate benchmarks.
  - Periodic offline model retraining as new public phishing and AI-image datasets are published.
