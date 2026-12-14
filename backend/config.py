"""
Application configuration for CyberSentinel AI.
Reads settings from environment variables (.env) with safe local defaults.
"""

from __future__ import annotations

import os
import secrets
from pathlib import Path

from dotenv import load_dotenv

# Resolve project directories
BACKEND_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BACKEND_DIR.parent

# Load .env file from project root if present
load_dotenv(PROJECT_ROOT / ".env")


def _load_or_create_jwt_secret() -> str:
    """
    Load JWT_SECRET_KEY from environment.
    If not set (e.g. first run before .env is created), generate a cryptographically
    strong per-process key or read from a local secret file if configured.
    """
    env_secret = os.getenv("JWT_SECRET_KEY", "").strip()
    if env_secret and env_secret != "change-this-to-a-long-random-secret-key-before-running":
        return env_secret

    # Fallback: persist a generated local key in .env if .env does not exist yet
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

DATA_DIR: Path = BACKEND_DIR / "data"
MODELS_DIR: Path = BACKEND_DIR / "models"
BACKUPS_DIR: Path = PROJECT_ROOT / "backups"

_raw_db_path = os.getenv("CYBERSENTINEL_DB_PATH", "backend/data/cybersentinel.db")
DEFAULT_DB_PATH: Path = (
    Path(_raw_db_path)
    if Path(_raw_db_path).is_absolute()
    else (PROJECT_ROOT / _raw_db_path)
)

APP_HOST: str = os.getenv("APP_HOST", "127.0.0.1")
APP_PORT: int = int(os.getenv("APP_PORT", "8000"))

HF_OFFLINE_MODE: bool = os.getenv("HF_OFFLINE_MODE", "1").strip() in {"1", "true", "True", "yes"}

# Detection risk level thresholds (application-level policy)
RISK_LOW_MAX = 34
RISK_SUSPICIOUS_MAX = 64
