"""
Application configuration for CyberSentinel AI.
Reads settings from environment variables (.env in local dev or Railway env vars
in cloud deployment) with safe, persistent defaults.
"""

from __future__ import annotations

import logging
import os
import secrets
from pathlib import Path

from dotenv import load_dotenv

logger = logging.getLogger("cybersentinel.config")

# Resolve project directories
BACKEND_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BACKEND_DIR.parent

# Load .env file from project root if present (local development)
load_dotenv(PROJECT_ROOT / ".env")

IS_RAILWAY: bool = bool(
    os.getenv("RAILWAY_ENVIRONMENT")
    or os.getenv("RAILWAY_PROJECT_ID")
    or os.getenv("RAILWAY_SERVICE_ID")
)
ENVIRONMENT: str = os.getenv(
    "ENVIRONMENT",
    "production" if IS_RAILWAY else "development",
).strip().lower()


def _resolve_default_db_path() -> Path:
    """
    Resolve SQLite database location:
    1. Explicit DATABASE_PATH or CYBERSENTINEL_DB_PATH environment variable
    2. Persistent Railway volume at /data/cybersentinel.db when /data exists
    3. Local workspace fallback at backend/data/cybersentinel.db
    """
    explicit = (
        os.getenv("DATABASE_PATH", "").strip()
        or os.getenv("CYBERSENTINEL_DB_PATH", "").strip()
    )
    if explicit:
        p = Path(explicit)
        return p if p.is_absolute() else (PROJECT_ROOT / p)

    railway_volume = Path("/data")
    if railway_volume.is_dir():
        return railway_volume / "cybersentinel.db"

    return PROJECT_ROOT / "backend" / "data" / "cybersentinel.db"


DATA_DIR: Path = BACKEND_DIR / "data"
MODELS_DIR: Path = BACKEND_DIR / "models"
BACKUPS_DIR: Path = PROJECT_ROOT / "backups"
DEFAULT_DB_PATH: Path = _resolve_default_db_path()


def _load_or_create_jwt_secret() -> str:
    """
    Load JWT_SECRET_KEY from environment variables.
    - Production (Railway): strongly prefers explicit JWT_SECRET_KEY env var.
      If omitted, falls back to a persisted secret inside /data/.jwt_secret so
      sessions survive restarts while logging a clear warning.
    - Local development: persists a generated secret in .env if missing.
    """
    env_secret = os.getenv("JWT_SECRET_KEY", "").strip()
    if env_secret and env_secret != "change-this-to-a-long-random-secret-key-before-running":
        return env_secret

    if IS_RAILWAY or ENVIRONMENT == "production":
        logger.warning(
            "JWT_SECRET_KEY is not set in environment variables! Set a strong random "
            "JWT_SECRET_KEY in Railway service variables for production security."
        )
        secret_file = DEFAULT_DB_PATH.parent / ".jwt_secret"
        try:
            secret_file.parent.mkdir(parents=True, exist_ok=True)
            if secret_file.exists():
                stored = secret_file.read_text(encoding="utf-8").strip()
                if len(stored) >= 32:
                    return stored
            generated = secrets.token_urlsafe(48)
            secret_file.write_text(generated, encoding="utf-8")
            try:
                os.chmod(secret_file, 0o600)
            except OSError:
                pass
            return generated
        except OSError:
            return secrets.token_urlsafe(48)

    # Local development fallback: persist generated key in .env if missing
    env_file = PROJECT_ROOT / ".env"
    if not env_file.exists():
        generated = secrets.token_urlsafe(48)
        try:
            env_file.write_text(
                f"JWT_SECRET_KEY={generated}\n"
                "JWT_EXPIRE_MINUTES=120\n"
                "MAX_IMAGE_UPLOAD_MB=5\n"
                "MAX_EMAIL_UPLOAD_MB=2\n"
                "APP_HOST=127.0.0.1\n"
                "APP_PORT=8000\n"
                "HF_OFFLINE_MODE=1\n",
                encoding="utf-8",
            )
            return generated
        except OSError:
            pass

    return secrets.token_urlsafe(48)


JWT_SECRET_KEY: str = _load_or_create_jwt_secret()
JWT_ALGORITHM: str = "HS256"
JWT_EXPIRE_MINUTES: int = int(os.getenv("JWT_EXPIRE_MINUTES", "120"))

MAX_IMAGE_UPLOAD_MB: int = int(os.getenv("MAX_IMAGE_UPLOAD_MB", "5"))
MAX_IMAGE_UPLOAD_BYTES: int = MAX_IMAGE_UPLOAD_MB * 1024 * 1024

MAX_EMAIL_UPLOAD_MB: int = int(os.getenv("MAX_EMAIL_UPLOAD_MB", "2"))
MAX_EMAIL_UPLOAD_BYTES: int = MAX_EMAIL_UPLOAD_MB * 1024 * 1024

MAX_TEXT_LENGTH: int = 50_000
MAX_URL_LENGTH: int = 2_048

# Image decompression safety limit (25 million pixels, prevents decompression bombs)
MAX_IMAGE_PIXELS: int = 25_000_000

# Bind to 0.0.0.0 and honor Railway's $PORT when running in cloud
_default_host = "0.0.0.0" if (IS_RAILWAY or os.getenv("PORT")) else "127.0.0.1"
APP_HOST: str = os.getenv("APP_HOST", _default_host)
APP_PORT: int = int(os.getenv("PORT") or os.getenv("APP_PORT") or "8000")

HF_OFFLINE_MODE: bool = os.getenv("HF_OFFLINE_MODE", "1").strip() in {"1", "true", "True", "yes"}
TORCH_NUM_THREADS: int = max(1, int(os.getenv("TORCH_NUM_THREADS", "2")))
PRELOAD_DEEPFAKE_MODEL: bool = os.getenv("PRELOAD_DEEPFAKE_MODEL", "0").strip() in {"1", "true", "True", "yes"}

# Detection risk level thresholds (application-level policy)
RISK_LOW_MAX = 34
RISK_SUSPICIOUS_MAX = 64
