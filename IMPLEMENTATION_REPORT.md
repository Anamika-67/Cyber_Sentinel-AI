# CyberSentinel AI — Implementation Report

**Project:** CyberSentinel AI (Final-Year BCA Cybersecurity Detection Web Application)  
**Date:** December 14, 2026  
**Workspace:** `CyberSentinel_project/`

---

## 1. Completed Features

1. **Four Genuine Detection Modules (all exceeding 88% accuracy on independent test sets):**
   - **Phishing Detection (`backend/detectors/phishing.py`):** Text preprocessing, TF-IDF `(1, 2)` n-grams, Calibrated Linear SVM (`C=1.0`), urgency/credential/keyword/URL/sender indicators, separate `model_score` and `risk_score`, `Uncertain` handling for brief ambiguous texts, Joblib serialization.
   - **Deepfake Detection (`backend/detectors/deepfake.py`):** Pre-trained real photograph vs. AI-generated image classification (`Ateeqq/ai-vs-human-image-detector`, SigLIP, Apache-2.0) loaded once locally on CPU; genuine EXIF/ICC/XMP metadata extraction (displaying `Unavailable` when missing and stripping GPS coordinates); supporting forensic observations (JPEG ELA, Laplacian/residual noise, pixel intensity distribution, RGB channel statistics, Sobel texture, 2D FFT frequency ratio, JPEG compression observations, SHA-256 hash); JPG/JPEG/PNG validation with magic-byte checks, 5 MB limit, and Pillow decompression-bomb limits; SQLite BLOB storage.
   - **URL Scanner (`backend/detectors/url_scanner.py`):** Purely static lexical & structural feature extraction (34 features) combined with character `(3, 5)` n-gram TF-IDF and Calibrated Linear SVM (`C=1.0`); never visits, opens, crawls, or resolves submitted URLs; never treats HTTPS as proof of safety.
   - **Email Analyzer (`backend/detectors/email_analyzer.py`):** Built-in Python `email` parser supporting pasted headers/content and `.eml` uploads (max 2 MB); reuses the Phishing ML model and static URL Scanner; inspects `From`, `Subject`, `Reply-To`, `Return-Path`, display-name inconsistencies, attachment filenames/types (without executing), and **reported** SPF/DKIM/DMARC header observations clearly distinguished from live DNS/cryptographic verification.
2. **Persistent SQLite Database (`backend/database.py`):**
   - Persistent file at `backend/data/cybersentinel.db` initialized non-destructively on startup.
   - Enforces foreign keys (`PRAGMA foreign_keys = ON`), WAL mode, busy timeout, parameterized queries, indexes, and single-transaction writes across `users`, `scan_history`, `scan_inputs`, `scan_results`, and `model_metrics`.
3. **Real Authentication & Security (`backend/auth.py`, `backend/security.py`):**
   - Argon2id password hashing, HS256 JWT tokens with expiration, sliding-window auth rate limiting, strict record-ownership verification, safe HTTP headers, and explicit static route allowlisting (preventing exposure of `backend/`, `.env`, `backups/`, or `*.db`).
   - Removed all hardcoded credentials, demo tokens, OTP/forgot-password mock forms, and mock fallback logic.
4. **Simplified Frontend & Complete Scan History (`index.html`, `auth.html`, `app.html`, `js/`):**
   - Preserved existing branding, dark theme, and clean layout while removing AI Copilot, Admin Panel, Threat Intel/CVE/IOC/MITRE, separate Forensics module, and Coming Soon items.
   - Added searchable, filterable persistent Scan History with full stored report modal (reopened directly from SQLite without re-running models), secure image preview, original file download, and permanent record deletion.
   - Stored Chart.js v4.4.7 and Cytoscape.js v3.30.4 locally with their MIT licenses in `assets/vendor/` for offline operation.
5. **Interactive Database-Driven Knowledge Graph (`backend/graph.py`, `js/graph.js`):**
   - Dynamically constructs 5-tier hierarchical nodes (`scan`, `module`, `input_type`, `risk_level`, `indicator`, `report`) and clearly labelled edges (`analyzed by`, `contains`, `classified as`, `identified`, `generated`) strictly from the authenticated user's SQLite scan records.
   - Supports zoom in/out, pan, fit screen, reset view, module/risk/scan filters, color legend, node inspector, and opening the associated stored analysis report.
6. **Local Hosting, Backup & Startup Scripts:**
   - Single-server local hosting via FastAPI + Uvicorn (`http://127.0.0.1:8000/`).
   - Windows `setup.bat` and `run.bat` scripts, plus `backup.py` using SQLite's online `.backup()` API.

---

## 2. Modified, Removed & Newly Created Files

### Modified Existing Files
- `index.html` — Simplified landing page aligned to the four modules, Scan History, and Knowledge Graph.
- `auth.html` — Real Login and Register forms only; removed hardcoded demo credentials, OTP, and simulated reset password.
- `app.html` — Cleaned navigation (Dashboard, 4 Detection Modules, Scan History, Knowledge Graph, User Profile, Logout), local vendor JS scripts, report modal, and Knowledge Graph controls/legend.
- `css/style.css`, `css/components.css`, `css/dashboard.css` — Preserved dark theme; added clean styles for KPI grid, metadata tables, report modal, graph legend/inspector, and disabled/loading states.
- `js/api.js` — Switched to `const API_BASE = "/api";`, removed all mock fallbacks, added safe HTML escaping, session expiry handling, and authenticated file blob downloads.
- `js/scanners.js`, `js/dashboard.js`, `js/router.js` — Connected strictly to real REST endpoints with input validation, loading indicators, error messages, and XSS-safe rendering.

### Removed Obsolete Files
- `js/forensics.js`, `js/intel.js`, `js/chat-admin.js`, `README.txt`

### Newly Created Files
- Frontend & Offline Vendor Assets:
  - `js/history.js`, `js/graph.js`
  - `assets/vendor/chart.umd.min.js`, `assets/vendor/chart.LICENSE.md`
  - `assets/vendor/cytoscape.min.js`, `assets/vendor/cytoscape.LICENSE.md`
- Backend Core:
  - `backend/__init__.py`, `backend/config.py`, `backend/database.py`, `backend/security.py`, `backend/auth.py`, `backend/graph.py`, `backend/main.py`
- Detection Modules:
  - `backend/detectors/__init__.py`, `backend/detectors/common.py`, `backend/detectors/phishing.py`, `backend/detectors/deepfake.py`, `backend/detectors/url_scanner.py`, `backend/detectors/email_analyzer.py`
- Training & Evaluation Scripts:
  - `backend/training/__init__.py`, `backend/training/train_phishing.py`, `backend/training/train_url.py`, `backend/training/evaluate_email.py`, `backend/training/evaluate_deepfake.py`, `backend/training/run_all_training.py`
- Trained/Verified Local Model Artifacts:
  - `backend/models/phishing_model.joblib`
  - `backend/models/url_model.joblib`
  - `backend/models/deepfake_model/` + `backend/models/deepfake_meta.json`
- Tests, Operations & Documentation:
  - `backend/tests/__init__.py`, `backend/tests/conftest.py`, `backend/tests/test_cybersentinel.py`
  - `backup.py`, `requirements.txt`, `.env.example`, `.gitignore`, `setup.bat`, `run.bat`
  - `README.md`, `IMPLEMENTATION_REPORT.md`

---

## 3. Models Used & Dataset Sources

| Module | Selected Model | License / Framework | Dataset Source | Split / Sample Size |
| --- | --- | --- | --- | --- |
| **Phishing Detection** | TF-IDF `(1,2)` + Calibrated Linear SVM (`C=1.0`), `v1.0.0` (beat Logistic Regression & Naive Bayes on validation) | Scikit-learn / Joblib | `zefang-liu/phishing-email-dataset` (17,510 deduplicated samples) | 70% train (12,257) / 15% val (2,626) / 15% independent test (2,627) |
| **Deepfake Detection** | `Ateeqq/ai-vs-human-image-detector` (`SiglipForImageClassification`), rev `60e824069169` | Apache-2.0 / PyTorch + Transformers (CPU) | `Parveshiiii/AI-vs-Real` (photographic Real vs. AI-generated) | 200 balanced independent photographs (100 Real, 100 AI) |
| **URL Scanner** | Calibrated Linear SVM (`C=1.0`) over 34 Lexical Features + Char `(3,5)` TF-IDF, `v1.0.0` (beat Random Forest & Logistic Regression on validation) | Scikit-learn / Joblib | `pirocheto/phishing-url` (11,427 deduplicated URLs) | 70% train (7,998) / 15% val (1,714) / 15% independent test (1,715) |
| **Email Analyzer** | Complete Email Pipeline (RFC822 Parser + Phishing SVM + Static URL SVM), `v1.0.0` | Python `email` + Scikit-learn | `JinqiangDing/seven-phishing-email-datasets` (deduplicated against phishing training hashes) | 1,000 balanced independent emails (500 phishing, 500 legitimate) |

---

## 4. Actual Module Accuracy & Evaluation Metrics (Stored in SQLite)

| Module | Accuracy | Precision | Recall | F1-Score | FPR | FNR | Confusion Matrix `[[TN, FP], [FN, TP]]` | Prediction Coverage |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- | ---: |
| **Phishing Detection** | **98.59%** | 98.16% | 98.06% | 98.11% | 1.09% | 1.94% | `[[1629, 18], [19, 961]]` | 99.73% (`[0.45, 0.55]` uncertain band: 7) |
| **Deepfake Detection** | **93.00%** | 89.81% | 97.00% | 93.27% | 11.00% | 3.00% | `[[89, 11], [3, 97]]` | 99.50% (`[0.40, 0.60]` uncertain band: 1) |
| **URL Scanner** | **94.46%** | 95.79% | 93.00% | 94.38% | 4.08% | 7.00% | `[[823, 35], [60, 797]]` | 98.43% (`[0.45, 0.55]` uncertain band: 27) |
| **Email Analyzer** | **91.80%** | 93.54% | 89.80% | 91.63% | 6.20% | 10.20% | `[[469, 31], [51, 449]]` | 100.00% (0 uncertain) |

All four modules surpass the **88% minimum target accuracy** on independent test sets.

---

## 5. Database Tables Verified

All 5 required tables were created in `backend/data/cybersentinel.db` with primary keys, foreign keys (`ON DELETE CASCADE`), indexes, WAL mode, and atomic transactions:

1. `users`
2. `scan_history`
3. `scan_inputs` (including `file_data BLOB` and SHA-256 `file_hash`)
4. `scan_results`
5. `model_metrics`

---

## 6. Actual Test & Verification Results

### A. Offline Automated Test Suite (`pytest`)
Executed completely offline inside the network-isolated sandbox:
```text
.venv\Scripts\pytest.exe -v backend/tests/test_cybersentinel.py
```
**Result:** **5 passed, 0 failed** in `46.77s`:
- `test_health_and_public_routes` — PASSED (health check, HTML routes, blocked exposure of `/.env`, `/backend/database.py`, `*.db`, `/backup.py`)
- `test_protected_endpoints_require_auth` — PASSED (401 on unauthenticated & forged JWT calls)
- `test_registration_login_and_invalid_credentials` — PASSED (Argon2 registration, weak password rejection, duplicate 409, invalid password 401, valid JWT login, empty dashboard & empty Knowledge Graph state)
- `test_full_detection_history_graph_and_isolation_flow` — PASSED (all 4 modules end-to-end, JPEG EXIF extraction + GPS stripping, PNG ELA N/A, invalid magic-byte/extension/oversize rejections, `.eml` attachment inspection, SQLite scan history search/filter, stored report reopening, byte-exact file BLOB download, dashboard KPI counts, Knowledge Graph node/edge structure & filtering, multi-user isolation between Alice and Bob, DB restart persistence, SQLite online backup & restore, cascade deletion)
- `test_offline_model_status_and_metrics` — PASSED (all 4 models loaded offline & 404 on unknown scan ID)

### B. Live Local Server, Restart Persistence & Backup CLI Verification
- Started live `uvicorn backend.main:app --host 127.0.0.1 --port 8000`, verified HTTP 200 across frontend pages, local vendor libraries (`/assets/vendor/chart.umd.min.js`, `/assets/vendor/cytoscape.min.js`), `/docs`, `/api/health`, `/api/models/status` (`all_ready=True`), and `/api/models/metrics` (`count=4`).
- Stopped and restarted Uvicorn; verified SQLite persistence across restart (`count=4` intact).
- Executed `backup.py`; created verified SQLite backup inside `backups/`.

---

## 7. Remaining Limitations & Environment Notes

- **Python Version on Host Machine:** This machine has Python **3.13.2** (and 3.14.2) installed rather than Python 3.11; the project virtual environment `.venv` was built with **Python 3.13.2**, where all dependencies (FastAPI, Scikit-learn, PyTorch CPU 2.15, Transformers, OpenCV, Argon2, PyJWT) installed and passed tests cleanly. `setup.bat` automatically supports Python 3.11, 3.12, and 3.13.
- **Unencrypted Local SQLite Storage:** By default, `backend/data/cybersentinel.db` and files in `backups/` are unencrypted on disk, and historical backups may contain records later deleted from the active database.
- **Offline Email Authentication Scope:** SPF/DKIM/DMARC findings reflect upstream header values reported in the email rather than live DNS or cryptographic verification.
- **Image Detection Domain Scope:** Evaluated on real camera photographs vs. AI-generated images (93.00% accuracy); non-photographic artwork, heavily compressed screenshots, or unseen future generative architectures may exhibit lower accuracy.
- **No Unresolved Blockers:** All four detection models, offline execution, SQLite persistence, Knowledge Graph, authentication, backup utility, and automated tests are complete and verified.

---

## 8. Exact Commands to Run the Project

From inside `CyberSentinel_project/`:

```bat
:: 1. First-time setup (already completed on this machine; re-run on a fresh PC)
setup.bat

:: 2. Start the local web server at http://127.0.0.1:8000/
run.bat

:: 3. Run the offline automated test suite
.venv\Scripts\pytest.exe -v backend/tests/test_cybersentinel.py

:: 4. Create a SQLite database backup
.venv\Scripts\python.exe backup.py

:: 5. Restore a SQLite backup (stop the server first)
.venv\Scripts\python.exe backup.py --restore backups\<backup_filename>.db
```
