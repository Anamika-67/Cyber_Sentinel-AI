"""
Security utilities for CyberSentinel AI:
- Argon2 password hashing and verification
- JWT token creation and validation
- Sliding-window rate limiting for authentication endpoints
- File signature (magic byte) and image safety validation
- SHA-256 hashing and input sanitization helpers
"""

from __future__ import annotations

import hashlib
import io
import re
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Any, Deque

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from PIL import Image, UnidentifiedImageError

from backend.config import (
    JWT_ALGORITHM,
    JWT_EXPIRE_MINUTES,
    JWT_SECRET_KEY,
    MAX_IMAGE_PIXELS,
    MAX_IMAGE_UPLOAD_BYTES,
)

# Enforce Pillow decompression bomb protection globally
Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS

_password_hasher = PasswordHasher(
    time_cost=2,
    memory_cost=65536,
    parallelism=2,
)

# Supported image magic byte signatures
JPEG_MAGIC = b"\xff\xd8\xff"
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"

ALLOWED_IMAGE_EXTENSIONS = {".jpg", ".jpeg", ".png"}


# ---------------------------------------------------------------------------
# Password Hashing (Argon2)
# ---------------------------------------------------------------------------

def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return _password_hasher.hash(plain_password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plaintext password against a stored Argon2 hash."""
    try:
        return _password_hasher.verify(password_hash, plain_password)
    except (VerifyMismatchError, InvalidHashError, ValueError):
        return False


def validate_password_strength(password: str) -> tuple[bool, str]:
    """Validate minimum password security rules."""
    if len(password) < 8:
        return False, "Password must be at least 8 characters long."
    if len(password) > 128:
        return False, "Password must not exceed 128 characters."
    if not re.search(r"[A-Za-z]", password) or not re.search(r"\d", password):
        return False, "Password must include at least one letter and one number."
    return True, ""


# ---------------------------------------------------------------------------
# JWT Session Tokens
# ---------------------------------------------------------------------------

def create_access_token(user_id: int, email: str, name: str) -> tuple[str, str]:
    """Create a signed JWT access token with expiration. Returns (token, expires_at_iso)."""
    now = datetime.now(timezone.utc)
    expires = now + timedelta(minutes=JWT_EXPIRE_MINUTES)
    payload = {
        "sub": str(user_id),
        "email": email,
        "name": name,
        "iat": int(now.timestamp()),
        "exp": int(expires.timestamp()),
    }
    token = jwt.encode(payload, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)
    return token, expires.strftime("%Y-%m-%dT%H:%M:%SZ")


def decode_access_token(token: str) -> dict[str, Any]:
    """Decode and validate a JWT access token. Raises jwt.PyJWTError on failure."""
    return jwt.decode(token, JWT_SECRET_KEY, algorithms=[JWT_ALGORITHM])


# ---------------------------------------------------------------------------
# In-Memory Sliding Window Rate Limiter (for Auth Endpoints)
# ---------------------------------------------------------------------------

class AuthRateLimiter:
    """Simple sliding-window rate limiter keyed by client IP + action."""

    def __init__(self, max_attempts: int = 15, window_seconds: int = 300) -> None:
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._attempts: dict[str, Deque[float]] = defaultdict(deque)

    def check_and_record(self, key: str) -> tuple[bool, int]:
        """
        Check whether the key is within the allowed attempt limit.
        Returns (allowed, retry_after_seconds).
        """
        now = time.monotonic()
        bucket = self._attempts[key]
        cutoff = now - self.window_seconds
        while bucket and bucket[0] < cutoff:
            bucket.popleft()

        if len(bucket) >= self.max_attempts:
            retry_after = max(1, int(self.window_seconds - (now - bucket[0])))
            return False, retry_after

        bucket.append(now)
        return True, 0

    def reset(self) -> None:
        """Clear recorded attempts (used by test fixtures)."""
        self._attempts.clear()


auth_rate_limiter = AuthRateLimiter(max_attempts=15, window_seconds=300)


# ---------------------------------------------------------------------------
# File Validation & Hashing
# ---------------------------------------------------------------------------

def compute_sha256(data: bytes) -> str:
    """Return the hex SHA-256 digest of bytes."""
    return hashlib.sha256(data).hexdigest()


def sanitize_filename(filename: str) -> str:
    """Remove path traversal segments and unsafe characters from uploaded filenames."""
    base = filename.replace("\\", "/").split("/")[-1].strip()
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", base)
    return cleaned[:120] or "uploaded_file"


def validate_image_upload(
    filename: str,
    file_bytes: bytes,
    max_bytes: int = MAX_IMAGE_UPLOAD_BYTES,
) -> tuple[bool, str, str]:
    """
    Validate an uploaded image strictly by:
    1. Non-empty and within configured upload size limit
    2. Allowed file extension (.jpg, .jpeg, .png)
    3. Magic byte signature (JPEG or PNG)
    4. Pillow image verification & decompression pixel limit

    Returns (is_valid, error_message, detected_mime_type).
    """
    if not file_bytes:
        return False, "Uploaded file is empty.", ""

    if len(file_bytes) > max_bytes:
        max_mb = round(max_bytes / (1024 * 1024), 2)
        return False, f"File exceeds the maximum allowed size of {max_mb} MB.", ""

    safe_name = sanitize_filename(filename)
    ext = "." + safe_name.rsplit(".", 1)[-1].lower() if "." in safe_name else ""
    if ext not in ALLOWED_IMAGE_EXTENSIONS:
        return False, "Unsupported file format. Only JPG, JPEG, and PNG images are allowed.", ""

    if file_bytes.startswith(JPEG_MAGIC):
        detected_mime = "image/jpeg"
        expected_formats = {"JPEG", "MPO"}
    elif file_bytes.startswith(PNG_MAGIC):
        detected_mime = "image/png"
        expected_formats = {"PNG"}
    else:
        return (
            False,
            "Invalid file signature. The uploaded file does not match a valid JPEG or PNG header.",
            "",
        )

    try:
        with Image.open(io.BytesIO(file_bytes)) as img:
            img_format = (img.format or "").upper()
            width, height = img.size
            if width <= 0 or height <= 0:
                return False, "Image has invalid dimensions.", ""
            if width * height > MAX_IMAGE_PIXELS:
                return False, "Image dimensions exceed the maximum allowed pixel limit.", ""
            if img_format not in expected_formats:
                return False, "Image internal format does not match its file signature.", ""
            img.verify()
    except Image.DecompressionBombError:
        return False, "Image rejected due to decompression safety limits.", ""
    except (UnidentifiedImageError, OSError, ValueError):
        return False, "Uploaded file is corrupted or is not a valid image.", ""

    return True, "", detected_mime
