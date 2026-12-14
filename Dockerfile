# =========================================================================
# CyberSentinel AI — Production Dockerfile for Railway Cloud Hosting
# Serves FastAPI REST API + Static Frontend + 4 ML/DL Models + SQLite (/data)
# =========================================================================

FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    ENVIRONMENT=production \
    APP_HOST=0.0.0.0 \
    PORT=8000 \
    DATABASE_PATH=/data/cybersentinel.db \
    HF_OFFLINE_MODE=1 \
    TORCH_NUM_THREADS=2 \
    OMP_NUM_THREADS=2 \
    OPENBLAS_NUM_THREADS=2 \
    PRELOAD_DEEPFAKE_MODEL=0

WORKDIR /app

# Minimal native runtime libraries required by OpenCV headless & PyTorch CPU
RUN apt-get update && apt-get install -y --no-install-recommends \
    libgomp1 \
    libglib2.0-0 \
    && rm -rf /var/lib/apt/lists/*

# Install CPU-compatible production dependencies first (maximizes Docker layer cache)
COPY requirements-prod.txt ./
RUN pip install --upgrade pip && \
    pip install -r requirements-prod.txt

# Copy application source, static frontend, and committed trained Joblib models
COPY . .

# Prepare verified Deepfake SigLIP model weights at build time (no retraining at startup!)
# Temporarily enables Hub download ONLY for this single build step, then runtime stays 100% offline.
RUN HF_OFFLINE_MODE=0 python backend/prepare_models.py && \
    rm -rf /root/.cache/huggingface /root/.cache/pip

# Ensure persistent SQLite mount point exists (Railway attaches volume at /data)
RUN mkdir -p /data && chmod 755 /data

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --retries=3 \
    CMD python -c "import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.getenv(\"PORT\", \"8000\")}/api/health', timeout=5)"

# Single Uvicorn worker keeps PyTorch memory lean and avoids SQLite multi-process write lock contention.
# Honors Railway's dynamic $PORT and reverse-proxy X-Forwarded-For headers.
CMD ["sh", "-c", "exec uvicorn backend.main:app --host 0.0.0.0 --port ${PORT:-8000} --workers 1 --proxy-headers --forwarded-allow-ips='*'"]
