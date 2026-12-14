"""
Authentication dependency and Pydantic request/response models for CyberSentinel AI.
Implements genuine registration, login, and JWT-protected user resolution.
"""

from __future__ import annotations

from typing import Any
import re

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field, field_validator

from backend import database
from backend.security import (
    auth_rate_limiter,
    create_access_token,
    decode_access_token,
    hash_password,
    validate_password_strength,
    verify_password,
)

bearer_scheme = HTTPBearer(auto_error=False)


EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class RegisterRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=80)
    email: str = Field(..., min_length=5, max_length=120)
    password: str = Field(..., min_length=8, max_length=128)

    @field_validator("email")
    @classmethod
    def check_email(cls, v: str) -> str:
        cleaned = v.strip().lower()
        if not EMAIL_PATTERN.match(cleaned):
            raise ValueError("Please provide a valid email address.")
        return cleaned


class LoginRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=120)
    password: str = Field(..., min_length=1, max_length=128)

    @field_validator("email")
    @classmethod
    def check_email(cls, v: str) -> str:
        cleaned = v.strip().lower()
        if not EMAIL_PATTERN.match(cleaned):
            raise ValueError("Please provide a valid email address.")
        return cleaned


def _client_key(request: Request, action: str) -> str:
    forwarded = request.headers.get("x-forwarded-for", "").strip()
    if forwarded:
        host = forwarded.split(",")[0].strip() or "unknown"
    else:
        host = request.client.host if request.client else "unknown"
    return f"{action}:{host}"


def register_user_account(payload: RegisterRequest, request: Request) -> dict[str, Any]:
    """Create a new user account with Argon2 password hashing and issue a JWT token."""
    allowed, retry_after = auth_rate_limiter.check_and_record(_client_key(request, "register"))
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many registration attempts. Please try again in {retry_after} seconds.",
        )

    valid_pw, err_msg = validate_password_strength(payload.password)
    if not valid_pw:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=err_msg)

    existing = database.get_user_by_email(str(payload.email))
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email address already exists.",
        )

    pw_hash = hash_password(payload.password)
    user = database.create_user(payload.name, str(payload.email), pw_hash)
    token, expires_at = create_access_token(user["user_id"], user["email"], user["name"])

    return {
        "status": "registered",
        "token": token,
        "token_type": "bearer",
        "expires_at": expires_at,
        "user": user,
    }


def authenticate_user_account(payload: LoginRequest, request: Request) -> dict[str, Any]:
    """Authenticate an existing user with Argon2 verification and issue a JWT token."""
    allowed, retry_after = auth_rate_limiter.check_and_record(_client_key(request, "login"))
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many login attempts. Please try again in {retry_after} seconds.",
        )

    user_row = database.get_user_by_email(str(payload.email))
    if not user_row or not verify_password(payload.password, user_row["password_hash"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email address or password.",
        )

    public_user = database.get_user_by_id(int(user_row["user_id"]))
    assert public_user is not None
    token, expires_at = create_access_token(
        public_user["user_id"], public_user["email"], public_user["name"]
    )
    return {
        "status": "authenticated",
        "token": token,
        "token_type": "bearer",
        "expires_at": expires_at,
        "user": public_user,
    }


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> dict[str, Any]:
    """FastAPI dependency that validates the Bearer JWT and loads the user from SQLite."""
    if credentials is None or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Please sign in.",
        )

    try:
        payload = decode_access_token(credentials.credentials)
        user_id = int(payload["sub"])
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Your session has expired. Please sign in again.",
        )
    except (jwt.PyJWTError, KeyError, ValueError):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication token. Please sign in again.",
        )

    user = database.get_user_by_id(user_id)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account not found. Please sign in again.",
        )
    return user
