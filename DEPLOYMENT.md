# CyberSentinel AI — Railway Cloud Deployment Guide

This guide explains how to deploy the complete **CyberSentinel AI** full-stack application (FastAPI backend, static frontend, all four trained ML/DL models, four independent Knowledge Graphs, and persistent SQLite database) to a single public URL on **Railway**.

---

## 1. Deployment Architecture Overview

- **Single Public Origin**: FastAPI serves both the REST API (`/api/*`) and the static frontend (`/`, `/auth.html`, `/app.html`, `/css/*`, `/js/*`, `/assets/*`) from one Uvicorn process bound to `0.0.0.0:$PORT`. All frontend API calls use relative `/api` paths (zero `localhost` or `127.0.0.1` references).
- **Containerized Build (`Dockerfile` + `railway.toml`)**:
  - Uses `python:3.13-slim` with **CPU-only PyTorch** and **`opencv-python-headless`** (`requirements-prod.txt`).
  - Bundles the three trained Scikit-learn Joblib models directly from Git (`phishing_model.joblib`, `url_model.joblib`, `email_spam_model.joblib`, ~2.1 MB total).
  - Downloads the verified pre-trained Deepfake vision model (`Ateeqq/ai-vs-human-image-detector`, revision `60e824069169`, Apache-2.0, ~354 MB) **once during `docker build`** via `backend/prepare_models.py` — **no models are ever retrained or downloaded during server startup**.
  - Runtime runs with `HF_OFFLINE_MODE=1` and `--workers 1` (single worker prevents duplicating PyTorch RAM and avoids SQLite write contention).
- **Persistent SQLite Volume (`/data`)**:
  - Configured via `DATABASE_PATH=/data/cybersentinel.db` (and automatically falls back to `/data/cybersentinel.db` whenever `/data` is mounted).
  - Preserves all user accounts, profile photos/banners, uploaded files (BLOBs), scan history, reports, and Knowledge Graph data across restarts and redeployments.
  - On first boot with an empty volume, `backend/models/evaluated_metrics.json` seeds the genuinely evaluated model accuracy metrics automatically without retraining.

---

## 2. Prerequisites

1. A **GitHub** account and repository containing the `CyberSentinel_project/` folder contents at the repository root (or configured as Railway **Root Directory**).
2. A **Railway** account (https://railway.app) on a plan that supports **Persistent Volumes** and at least **2 GB RAM** (see Section 6).
3. Ensure `.env`, `backend/data/*.db`, and `backend/training/datasets/` are **NOT** committed (already excluded in `.gitignore` and `.dockerignore`).

---

## 3. Step-by-Step Railway Deployment Instructions

### Step 1: Push the Project to GitHub
From inside `CyberSentinel_project/`:
```bash
git status
# Verify .env and *.db files are NOT tracked
git remote add origin https://github.com/<your-username>/cybersentinel-ai.git
git push -u origin master
```
> **Note**: Do **not** push `backend/models/deepfake_model/model.safetensors` (354 MB) to GitHub — GitHub rejects files over 100 MB, and our `Dockerfile` fetches that pinned verified Apache-2.0 model automatically during the Railway Docker build.

### Step 2: Create a New Railway Project
1. Log in to **Railway** → click **New Project** → **Deploy from GitHub repo**.
2. Select your `cybersentinel-ai` repository.
3. If `Dockerfile` is inside a subfolder (`CyberSentinel_project/`), open **Service Settings → Source → Root Directory** and set it to `CyberSentinel_project`.
4. Railway automatically detects `railway.toml` and `Dockerfile` and uses the Docker builder.

### Step 3: Attach a Persistent Volume at `/data` (CRITICAL)
1. In your Railway service, click **Volumes** (or press `Ctrl+K` → **Add Volume**).
2. Set the **Mount Path** to:
   ```
   /data
   ```
3. Recommended initial volume size: **1 GB – 5 GB** (stores `cybersentinel.db`, uploaded deepfake image BLOBs, `.eml` files, and profile photographs/banners).

### Step 4: Configure Required Environment Variables
Open your Railway service → **Variables** tab and add:

| Variable | Required | Value / Example | Purpose |
| :--- | :---: | :--- | :--- |
| `JWT_SECRET_KEY` | **YES** | Generate 64+ char random secret (see below) | Signs user JWT authentication tokens securely |
| `DATABASE_PATH` | **YES** | `/data/cybersentinel.db` | Stores SQLite persistently on the Railway volume |
| `ENVIRONMENT` | Recommended | `production` | Activates production logging and secret safeguards |
| `JWT_EXPIRE_MINUTES` | Optional | `120` | Session token lifetime in minutes |
| `MAX_IMAGE_UPLOAD_MB` | Optional | `5` | Max upload size for Deepfake Detection images |
| `MAX_EMAIL_UPLOAD_MB` | Optional | `2` | Max upload size for `.eml` uploads |
| `HF_OFFLINE_MODE` | Optional | `1` | Guarantees 100% offline inference inside container |
| `TORCH_NUM_THREADS` | Optional | `2` | Limits CPU threads for predictable RAM/CPU usage |
| `PRELOAD_DEEPFAKE_MODEL` | Optional | `0` | `0` = lazy-load on first image scan (fast <2s startup); `1` = load on boot |

Generate a cryptographically secure `JWT_SECRET_KEY` locally:
```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```
> **Note**: Railway automatically injects `PORT` at runtime — you do **not** need to manually set `PORT`.

### Step 5: Generate Your Public Domain
1. Go to **Service Settings → Networking → Public Networking**.
2. Click **Generate Domain** (or attach your custom domain).
3. Wait for the Docker build & `/api/health` healthcheck to turn green.

---

## 4. Post-Deployment Verification Checklist

Replace `https://<your-app>.up.railway.app` with your generated Railway URL:

1. **Health Check**:
   ```bash
   curl https://<your-app>.up.railway.app/api/health
   ```
   Expected: HTTP `200` with `"status": "ok"`, `"database": "connected"`, `"environment": "railway"`.
2. **Model Availability**:
   ```bash
   curl https://<your-app>.up.railway.app/api/models/status
   ```
   Expected: `"all_ready": true` across `phishing`, `deepfake`, `url`, and `email`.
3. **Frontend & Auth**: Open `https://<your-app>.up.railway.app/` → register an account → sign in.
4. **Test All 4 Detection Modules**:
   - Run a **Phishing Detection** scan (message/SMS).
   - Upload a JPG/PNG to **Deepfake Detection** (note: first scan takes ~5–10s while SigLIP loads into RAM; subsequent scans take ~0.5–1.5s).
   - Scan a URL in **URL Scanner**.
   - Analyze headers/content or a `.eml` file in **Email Analyzer**.
5. **Verify Four Independent Knowledge Graphs**:
   - Open **Knowledge Graph** and filter independently across **Phishing Detection**, **Deepfake Detection**, **URL Scanner**, and **Email Analyzer** (or query `/api/graph/phishing`, `/api/graph/deepfake`, `/api/graph/url`, `/api/graph/email`).
6. **Verify Persistence Across Restart**:
   - Click **Redeploy** or **Restart** in Railway → refresh your browser → confirm your user account, Scan History, uploaded image preview, and Knowledge Graphs remain intact.

---

## 5. Estimated Resource & Memory Requirements

| Component | Disk / Image Size | Runtime RAM Estimate |
| :--- | :---: | :---: |
| Base `python:3.13-slim` + FastAPI + Scikit-learn + OpenCV headless | ~450 MB | ~90 MB |
| CPU-only PyTorch (`+cpu` wheel) + Transformers | ~550 MB | ~180 MB |
| Trained Joblib models (`phishing`, `url`, `email_spam`) | ~2.1 MB | ~35 MB |
| Deepfake SigLIP model (`Ateeqq/ai-vs-human-image-detector`) | ~354 MB | ~650–850 MB (lazy-loaded on first image scan) |
| **Total Container Image / Runtime** | **~1.4 GB image** | **~320 MB idle / ~1.1–1.4 GB peak** |

- **Recommended Railway Memory Allocation**: **2 GB RAM minimum** (4 GB recommended for comfortable headroom during concurrent image scans). Railway's free trial / 512 MB cap will **OOM** when loading the 354 MB PyTorch SigLIP deepfake model.
- **Startup Time**: **< 3 seconds** with `PRELOAD_DEEPFAKE_MODEL=0` (default), easily passing Railway's `healthcheckTimeout = 120`.

---

## 6. Troubleshooting

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| Container killed with `Exit Code 137 (OOMKilled)` during Deepfake scan | Service RAM limit is below ~1.5 GB | Upgrade Railway memory limit to ≥ 2 GB and keep `--workers 1`, `TORCH_NUM_THREADS=2`, `PRELOAD_DEEPFAKE_MODEL=0`. |
| Users logged out after every redeploy | `JWT_SECRET_KEY` not configured or `/data` volume not mounted | Set a fixed `JWT_SECRET_KEY` in Railway Variables and verify the `/data` volume is attached. |
| Scan history disappears after redeploy | Railway volume not mounted at `/data` or `DATABASE_PATH` points inside `/app` | Attach a Railway Volume at `/data` and set `DATABASE_PATH=/data/cybersentinel.db`. |
| Healthcheck fails with `503 Service Unavailable` | SQLite file path is not writable | Check Railway Volume mount path (`/data`) and inspect deploy logs for permission errors. |
| Docker build fails downloading Deepfake model | Transient Hugging Face Hub timeout | Re-run the Railway deploy; `backend/prepare_models.py` pulls pinned Apache-2.0 weights from `Ateeqq/ai-vs-human-image-detector@60e824069169`. |
| First Deepfake scan feels slow (~8s) | SigLIP is lazy-loaded into CPU RAM on first request | Expected behavior for fast startup; set `PRELOAD_DEEPFAKE_MODEL=1` if you prefer eager loading at boot. |
