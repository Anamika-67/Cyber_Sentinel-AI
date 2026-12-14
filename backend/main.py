"""
CyberSentinel AI — FastAPI Application Entrypoint.

Serves both the REST API (/api/*) and the static frontend (index.html,
auth.html, app.html, /css, /js, /assets) from a single local Uvicorn server
at http://127.0.0.1:8000/.

Security note:
- Never exposes backend/, .env, backups/, database files, or model weights.
- Protects all user-specific endpoints with JWT authentication and ownership checks.
"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

from fastapi import Depends, FastAPI, File, HTTPException, Query, Request, Response, UploadFile, status
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from backend import auth, database, graph
from backend.config import (
    ENVIRONMENT,
    IS_RAILWAY,
    MAX_EMAIL_UPLOAD_BYTES,
    MAX_IMAGE_UPLOAD_BYTES,
    MAX_TEXT_LENGTH,
    MAX_URL_LENGTH,
    PRELOAD_DEEPFAKE_MODEL,
    PROJECT_ROOT,
)
from backend.detectors import deepfake, email_analyzer, phishing, url_scanner
from backend.security import (
    compute_sha256,
    hash_password,
    sanitize_filename,
    validate_image_upload,
    validate_password_strength,
    verify_password,
)

logger = logging.getLogger("cybersentinel")
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Initialize SQLite schema on startup without overwriting existing records or retraining."""
    db_path = database.init_db()
    logger.info("CyberSentinel AI database ready at %s (env=%s)", db_path, ENVIRONMENT)
    # Preload lightweight scikit-learn Joblib models (<15 MB RAM, <1s startup)
    for loader_name, loader in (
        ("phishing", phishing.load_phishing_model),
        ("url", url_scanner.load_url_model),
        ("email_spam", email_analyzer.load_email_spam_model),
    ):
        try:
            loader()
            logger.info("Loaded %s model into memory.", loader_name)
        except FileNotFoundError:
            logger.warning("%s model not found yet; run training scripts before scanning.", loader_name)
        except Exception as exc:
            logger.warning("Could not pre-load %s model: %s", loader_name, exc)

    # Optionally preload SigLIP deepfake model when PRELOAD_DEEPFAKE_MODEL=1;
    # otherwise lazy-load on first Deepfake scan for fast Railway healthchecks & lower idle RAM.
    if PRELOAD_DEEPFAKE_MODEL:
        try:
            deepfake.load_deepfake_model()
            logger.info("Pre-loaded deepfake vision model into memory.")
        except Exception as exc:
            logger.warning("Could not pre-load deepfake model: %s", exc)
    yield


app = FastAPI(
    title="CyberSentinel AI",
    description=(
        "Defensive cybersecurity detection platform with four AI/ML detection modules "
        "(Phishing Detection, Deepfake Detection, URL Scanner, Email Analyzer), persistent "
        "SQLite storage, and four independent database-driven Knowledge Graphs."
    ),
    version="2.1.0",
    lifespan=lifespan,
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    """Attach defensive HTTP security headers to every response."""
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    return response


@app.exception_handler(Exception)
async def safe_unhandled_exception_handler(_request: Request, exc: Exception):
    """Never expose raw Python tracebacks or internal filesystem paths in API responses."""
    logger.exception("Unhandled application error: %s", exc)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "An internal server error occurred while processing your request."},
    )


# ---------------------------------------------------------------------------
# Request Schemas
# ---------------------------------------------------------------------------

class RegisterPayload(BaseModel):
    name: Optional[str] = Field(default=None, min_length=2, max_length=80)
    full_name: Optional[str] = Field(default=None, min_length=2, max_length=80)
    email: str = Field(..., min_length=5, max_length=120)
    password: str = Field(..., min_length=8, max_length=128)


class PhishingScanRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=MAX_TEXT_LENGTH)
    sender: Optional[str] = Field(default="", max_length=256)


class UrlScanRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=MAX_URL_LENGTH)


class ProfileUpdateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=80)
    phone: str = Field(default="", max_length=32)
    bio: str = Field(default="", max_length=500)
    account_type: str = Field(default="Individual")
    university_name: str = Field(default="", max_length=160)
    course_degree: str = Field(default="", max_length=160)
    university_email: str = Field(default="", max_length=120)
    graduation_year: str = Field(default="", max_length=10)


class PasswordChangeRequest(BaseModel):
    current_password: str = Field(..., min_length=1, max_length=128)
    new_password: str = Field(..., min_length=8, max_length=128)


class SubscriptionPlanRequest(BaseModel):
    plan: str = Field(..., description="Free, Pro, or Business (local academic demonstration)")


class StudentTrialRequest(BaseModel):
    action: str = Field(..., description="submit or confirm_demo")
    university_name: str = Field(default="", max_length=160)
    course_degree: str = Field(default="", max_length=160)
    university_email: str = Field(default="", max_length=120)
    graduation_year: str = Field(default="", max_length=10)


# ---------------------------------------------------------------------------
# System Endpoints
# ---------------------------------------------------------------------------

@app.get("/health", include_in_schema=False)
@app.get("/api/health")
def health_check(response: Response) -> dict[str, Any]:
    """Verify server and persistent SQLite database connectivity (used by Railway healthcheck)."""
    try:
        with database.db_session() as conn:
            conn.execute("SELECT 1").fetchone()
        db_ok = True
    except Exception:
        db_ok = False

    if not db_ok:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE

    return {
        "status": "ok" if db_ok else "degraded",
        "service": "CyberSentinel AI",
        "environment": "railway" if IS_RAILWAY else ENVIRONMENT,
        "database": "connected" if db_ok else "error",
        "timestamp": database.utc_now_iso(),
    }


@app.get("/api/models/status")
def models_status() -> dict[str, Any]:
    """Report readiness, memory status, and metadata for all four detection modules."""
    phish_st = phishing.get_phishing_model_status()
    url_st = url_scanner.get_url_model_status()
    deep_st = deepfake.get_deepfake_model_status()
    spam_art = email_analyzer.load_email_spam_model()
    email_ready = bool(phish_st["ready"] and url_st["ready"])

    email_model_name = None
    if email_ready:
        if spam_art is not None:
            email_model_name = (
                f"Email Pipeline ({phish_st.get('model_name')} + "
                f"{spam_art.get('model_name')} + {url_st.get('model_name')})"
            )
        else:
            email_model_name = f"Email Pipeline ({phish_st.get('model_name')} + {url_st.get('model_name')})"

    return {
        "modules": {
            "phishing": phish_st,
            "deepfake": {
                **deep_st,
                "loaded_in_memory": deepfake._cached_model is not None,
            },
            "url": url_st,
            "email": {
                "module": "email",
                "ready": email_ready,
                "spam_classifier_ready": spam_art is not None,
                "model_name": email_model_name,
                "model_version": (
                    spam_art.get("model_version", phish_st.get("model_version"))
                    if spam_art is not None
                    else phish_st.get("model_version")
                ) if email_ready else None,
                "error": None if email_ready else "Requires phishing and URL models to be ready.",
            },
        },
        "all_ready": bool(phish_st["ready"] and url_st["ready"] and deep_st["ready"]),
    }


@app.get("/api/models/metrics")
def model_metrics() -> dict[str, Any]:
    """Return actual evaluated model metrics stored in SQLite."""
    latest = database.get_latest_model_metrics()
    return {
        "metrics": latest,
        "count": len(latest),
    }


# ---------------------------------------------------------------------------
# Authentication Endpoints
# ---------------------------------------------------------------------------

@app.post("/api/auth/register", status_code=status.HTTP_201_CREATED)
def api_register(payload: RegisterPayload, request: Request) -> dict[str, Any]:
    resolved_name = (payload.name or payload.full_name or "").strip()
    if len(resolved_name) < 2:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Please provide your full name (at least 2 characters).",
        )
    try:
        req = auth.RegisterRequest(
            name=resolved_name,
            email=payload.email,
            password=payload.password,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Please provide a valid email address and password.",
        ) from exc
    return auth.register_user_account(req, request)


@app.post("/api/auth/login")
def api_login(payload: auth.LoginRequest, request: Request) -> dict[str, Any]:
    return auth.authenticate_user_account(payload, request)


@app.get("/api/auth/me")
def api_me(current_user: dict[str, Any] = Depends(auth.get_current_user)) -> dict[str, Any]:
    stats = database.get_dashboard_stats(current_user["user_id"])
    return {
        "user": current_user,
        "summary": {
            "total_completed_scans": stats["kpis"]["total_completed_scans"],
            "high_risk_scans": stats["kpis"]["high_risk_scans"],
        },
    }


# ---------------------------------------------------------------------------
# User Profile, Student Verification & Local Demonstration Subscription APIs
# ---------------------------------------------------------------------------

ALLOWED_ACCOUNT_TYPES = {"Individual", "Student", "Business"}
ALLOWED_PLANS = {"Free", "Pro", "Business"}
MAX_PROFILE_PHOTO_BYTES = 2 * 1024 * 1024  # 2 MB
MAX_PROFILE_BANNER_BYTES = 8 * 1024 * 1024  # 8 MB


@app.get("/api/profile")
def api_get_profile(
    current_user: dict[str, Any] = Depends(auth.get_current_user),
) -> dict[str, Any]:
    stats = database.get_dashboard_stats(current_user["user_id"])
    return {
        "profile": current_user,
        "summary": {
            "total_completed_scans": stats["kpis"]["total_completed_scans"],
            "high_risk_scans": stats["kpis"]["high_risk_scans"],
        },
    }


@app.put("/api/profile")
def api_update_profile(
    payload: ProfileUpdateRequest,
    current_user: dict[str, Any] = Depends(auth.get_current_user),
) -> dict[str, Any]:
    if payload.account_type not in ALLOWED_ACCOUNT_TYPES:
        raise HTTPException(
            status_code=400,
            detail="Account type must be Individual, Student, or Business.",
        )

    uni_email = payload.university_email.strip().lower()
    if uni_email and not auth.EMAIL_PATTERN.match(uni_email):
        raise HTTPException(status_code=400, detail="Please enter a valid university email address.")

    updated = database.update_user_profile(
        current_user["user_id"],
        name=payload.name,
        phone=payload.phone,
        bio=payload.bio,
        account_type=payload.account_type,
        university_name=payload.university_name,
        course_degree=payload.course_degree,
        university_email=uni_email,
        graduation_year=payload.graduation_year,
    )
    if not updated:
        raise HTTPException(status_code=404, detail="User profile not found.")
    return {"status": "updated", "profile": updated}


@app.post("/api/profile/photo")
async def api_upload_profile_photo(
    file: UploadFile = File(...),
    current_user: dict[str, Any] = Depends(auth.get_current_user),
) -> dict[str, Any]:
    safe_name = sanitize_filename(file.filename or "avatar.jpg")
    photo_bytes = await file.read(MAX_PROFILE_PHOTO_BYTES + 1)
    if len(photo_bytes) > MAX_PROFILE_PHOTO_BYTES:
        raise HTTPException(
            status_code=413,
            detail="Profile photograph must be 2 MB or smaller.",
        )
    valid, err_msg, mime = validate_image_upload(
        safe_name, photo_bytes, max_bytes=MAX_PROFILE_PHOTO_BYTES
    )
    if not valid:
        raise HTTPException(status_code=400, detail=err_msg)

    database.save_user_profile_photo(current_user["user_id"], photo_bytes, mime)
    updated = database.get_user_by_id(current_user["user_id"])
    return {"status": "uploaded", "profile": updated}


@app.get("/api/profile/photo")
def api_get_profile_photo(
    current_user: dict[str, Any] = Depends(auth.get_current_user),
) -> Response:
    rec = database.get_user_profile_photo(current_user["user_id"])
    if not rec:
        raise HTTPException(status_code=404, detail="No profile photograph uploaded.")
    return Response(
        content=rec["data"],
        media_type=rec["mime_type"],
        headers={"Cache-Control": "private, max-age=60"},
    )


@app.delete("/api/profile/photo")
def api_delete_profile_photo(
    current_user: dict[str, Any] = Depends(auth.get_current_user),
) -> dict[str, Any]:
    database.delete_user_profile_photo(current_user["user_id"])
    updated = database.get_user_by_id(current_user["user_id"])
    return {"status": "removed", "profile": updated}


@app.post("/api/profile/banner")
async def api_upload_profile_banner(
    file: UploadFile = File(...),
    current_user: dict[str, Any] = Depends(auth.get_current_user),
) -> dict[str, Any]:
    import io
    from PIL import Image, UnidentifiedImageError
    from .config import MAX_IMAGE_PIXELS

    safe_name = sanitize_filename(file.filename or "cover.jpg")
    banner_bytes = await file.read(MAX_PROFILE_BANNER_BYTES + 1)
    if not banner_bytes:
        raise HTTPException(status_code=400, detail="Uploaded background file is empty.")
    if len(banner_bytes) > MAX_PROFILE_BANNER_BYTES:
        raise HTTPException(
            status_code=413,
            detail="Background image must be 8 MB or smaller.",
        )

    valid, err_msg, mime = validate_image_upload(
        safe_name, banner_bytes, max_bytes=MAX_PROFILE_BANNER_BYTES
    )
    if not valid:
        # Also safely accept valid WEBP / re-encoded JPEG/PNG covers (e.g. web images saved as .jpg)
        try:
            Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS
            with Image.open(io.BytesIO(banner_bytes)) as img:
                fmt = (img.format or "").upper()
                if fmt not in {"JPEG", "MPO", "PNG", "WEBP"}:
                    raise HTTPException(status_code=400, detail=err_msg)
                w, h = img.size
                if w <= 0 or h <= 0 or (w * h) > MAX_IMAGE_PIXELS:
                    raise HTTPException(status_code=400, detail="Image dimensions exceed safety limits.")
                out = io.BytesIO()
                img.convert("RGB").save(out, format="JPEG", quality=88)
                banner_bytes = out.getvalue()
                mime = "image/jpeg"
        except HTTPException:
            raise
        except (UnidentifiedImageError, OSError, ValueError, Image.DecompressionBombError):
            raise HTTPException(status_code=400, detail=err_msg)

    database.save_user_profile_banner(current_user["user_id"], banner_bytes, mime)
    updated = database.get_user_by_id(current_user["user_id"])
    return {"status": "uploaded", "profile": updated}


@app.get("/api/profile/banner")
def api_get_profile_banner(
    current_user: dict[str, Any] = Depends(auth.get_current_user),
) -> Response:
    rec = database.get_user_profile_banner(current_user["user_id"])
    if not rec:
        raise HTTPException(status_code=404, detail="No background image uploaded.")
    return Response(
        content=rec["data"],
        media_type=rec["mime_type"],
        headers={"Cache-Control": "private, max-age=60"},
    )


@app.delete("/api/profile/banner")
def api_delete_profile_banner(
    current_user: dict[str, Any] = Depends(auth.get_current_user),
) -> dict[str, Any]:
    database.delete_user_profile_banner(current_user["user_id"])
    updated = database.get_user_by_id(current_user["user_id"])
    return {"status": "removed", "profile": updated}


@app.post("/api/profile/password")
def api_change_password(
    payload: PasswordChangeRequest,
    current_user: dict[str, Any] = Depends(auth.get_current_user),
) -> dict[str, Any]:
    user_row = database.get_user_by_email(current_user["email"])
    if not user_row or not verify_password(payload.current_password, user_row["password_hash"]):
        raise HTTPException(status_code=401, detail="Current password is incorrect.")

    valid, err = validate_password_strength(payload.new_password)
    if not valid:
        raise HTTPException(status_code=400, detail=err)

    new_hash = hash_password(payload.new_password)
    database.update_user_password(current_user["user_id"], new_hash)
    return {"status": "password_updated"}


@app.post("/api/profile/student-trial")
def api_student_trial(
    payload: StudentTrialRequest,
    current_user: dict[str, Any] = Depends(auth.get_current_user),
) -> dict[str, Any]:
    """
    Two-step transparent local academic demonstration workflow for student Pro trial:
    - 'submit': records university email & education details as submitted_pending_review
      (NEVER auto-verifies merely because of an educational domain).
    - 'confirm_demo': clearly labelled local demonstration manual approval that activates
      a 30-day simulated Pro trial stored in SQLite.
    """
    action = payload.action.strip().lower()
    if action not in {"submit", "confirm_demo"}:
        raise HTTPException(status_code=400, detail="Invalid student trial action.")

    uni_email = (payload.university_email or current_user.get("university_email") or "").strip().lower()
    uni_name = (payload.university_name or current_user.get("university_name") or "").strip()
    course = (payload.course_degree or current_user.get("course_degree") or "").strip()
    grad_year = (payload.graduation_year or current_user.get("graduation_year") or "").strip()

    if not uni_email or not auth.EMAIL_PATTERN.match(uni_email):
        raise HTTPException(
            status_code=400,
            detail="Please enter a valid university email address before applying.",
        )

    if action == "submit":
        updated = database.update_user_subscription(
            current_user["user_id"],
            subscription_plan=current_user.get("subscription_plan") or "Free",
            student_verification_status="submitted_pending_review",
            university_name=uni_name,
            course_degree=course,
            university_email=uni_email,
            graduation_year=grad_year,
            account_type="Student",
        )
        return {
            "status": "submitted_pending_review",
            "message": (
                "University email recorded as submitted (not yet verified). "
                "Because CyberSentinel AI runs offline without an external email verification service, "
                "you can complete manual demonstration verification below to preview the 30-day Student Pro trial."
            ),
            "profile": updated,
        }

    # action == "confirm_demo"
    if current_user.get("student_verification_status") not in {"submitted_pending_review", "demo_verified"}:
        raise HTTPException(
            status_code=400,
            detail="Submit your university email address first before confirming demonstration verification.",
        )

    now = datetime.now(timezone.utc)
    expires = now + timedelta(days=30)
    updated = database.update_user_subscription(
        current_user["user_id"],
        subscription_plan="Pro",
        student_verification_status="demo_verified",
        trial_start_date=now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        trial_expiration_date=expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
        university_name=uni_name,
        course_degree=course,
        university_email=uni_email,
        graduation_year=grad_year,
        account_type="Student",
    )
    return {
        "status": "demo_trial_activated",
        "message": (
            "Demonstration Student Pro trial activated for 30 days (local academic demonstration; "
            "no real billing or external university verification performed)."
        ),
        "profile": updated,
    }


@app.post("/api/subscription/plan")
def api_switch_plan(
    payload: SubscriptionPlanRequest,
    current_user: dict[str, Any] = Depends(auth.get_current_user),
) -> dict[str, Any]:
    """Local academic demonstration subscription plan selector (no payment processing)."""
    plan = payload.plan.strip().title()
    if plan not in ALLOWED_PLANS:
        raise HTTPException(status_code=400, detail="Plan must be Free, Pro, or Business.")

    updated = database.update_user_subscription(
        current_user["user_id"],
        subscription_plan=plan,
    )
    return {
        "status": "plan_updated_demo",
        "message": (
            f"Switched to the {plan} plan (local academic demonstration — no payment details "
            "were collected and no real financial transaction occurred)."
        ),
        "profile": updated,
    }


@app.get("/api/activity/recent")
def api_recent_activity(
    limit: int = Query(default=40, ge=1, le=100),
    current_user: dict[str, Any] = Depends(auth.get_current_user),
) -> dict[str, Any]:
    """
    Return recent user scan activity with privacy-safe titles grouped by
    Today, Yesterday, Previous 7 Days, and Older for the sidebar.
    """
    scans = database.list_user_scans(
        current_user["user_id"],
        include_failed=True,
        limit=limit,
    )
    now_date = datetime.now(timezone.utc).date()
    groups_order = ["Today", "Yesterday", "Previous 7 Days", "Older"]
    grouped: dict[str, list[dict[str, Any]]] = {g: [] for g in groups_order}

    for s in scans:
        raw_date = (s.get("scan_date") or "")[:10]
        try:
            d = datetime.strptime(raw_date, "%Y-%m-%d").date()
            delta = (now_date - d).days
        except ValueError:
            delta = 999

        if delta <= 0:
            bucket = "Today"
        elif delta == 1:
            bucket = "Yesterday"
        elif delta <= 7:
            bucket = "Previous 7 Days"
        else:
            bucket = "Older"

        grouped[bucket].append(
            {
                "scan_id": s["scan_id"],
                "title": s["activity_title"],
                "module_type": s["module_type"],
                "risk_level": s["risk_level"],
                "verdict": s["verdict"],
                "scan_date": s["scan_date"],
            }
        )

    non_empty_groups = [
        {"label": g, "items": grouped[g]} for g in groups_order if grouped[g]
    ]
    return {"groups": non_empty_groups, "total": len(scans)}


# ---------------------------------------------------------------------------
# Detection Endpoints (All Protected, Atomic SQLite Persistence)
# ---------------------------------------------------------------------------

@app.post("/api/scan/phishing")
def api_scan_phishing(
    payload: PhishingScanRequest,
    current_user: dict[str, Any] = Depends(auth.get_current_user),
) -> dict[str, Any]:
    text = payload.text.strip()
    sender = (payload.sender or "").strip()
    if not text:
        raise HTTPException(status_code=400, detail="Message text cannot be empty.")

    try:
        result = phishing.analyze_phishing_text(text=text, sender=sender)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        logger.exception("Phishing scan execution failed: %s", exc)
        database.save_scan_transaction(
            user_id=current_user["user_id"],
            module_type="phishing",
            verdict="Analysis Failed",
            risk_score=None,
            model_score=None,
            risk_level="Unavailable",
            analysis_status="failed",
            file_type="text/plain",
            file_size=len(text.encode("utf-8")),
            text_content=text,
            file_hash=compute_sha256(text.encode("utf-8")),
            analysis_report={"error": "Phishing model execution failed."},
        )
        raise HTTPException(
            status_code=503,
            detail="Phishing analysis could not be completed because the detection model is unavailable.",
        )

    full_report = {
        "verdict": result["verdict"],
        "risk_score": result["risk_score"],
        "model_score": result["model_score"],
        "risk_level": result["risk_level"],
        "detected_indicators": result["detected_indicators"],
        "explanation": result["explanation"],
        "scoring_policy": result["scoring_policy"],
        "metadata": result["metadata"],
        "extracted_features": result["extracted_features"],
    }

    scan_id, scan_date = database.save_scan_transaction(
        user_id=current_user["user_id"],
        module_type="phishing",
        verdict=result["verdict"],
        risk_score=result["risk_score"],
        model_score=result["model_score"],
        risk_level=result["risk_level"],
        analysis_status="completed",
        file_type="text/plain",
        file_size=len(text.encode("utf-8")),
        text_content=text,
        file_hash=compute_sha256(text.encode("utf-8")),
        metadata=result["metadata"],
        extracted_features=result["extracted_features"],
        detected_indicators=result["detected_indicators"],
        analysis_report=full_report,
        model_name=result["model_name"],
        model_version=result["model_version"],
        analysis_duration=result["analysis_duration"],
    )

    return {
        "scan_id": scan_id,
        "scan_date": scan_date,
        "analysis_status": "completed",
        **result,
    }


@app.post("/api/scan/deepfake")
async def api_scan_deepfake(
    file: UploadFile = File(...),
    current_user: dict[str, Any] = Depends(auth.get_current_user),
) -> dict[str, Any]:
    raw_name = file.filename or "uploaded_image.jpg"
    safe_name = sanitize_filename(raw_name)

    # Read up to MAX_IMAGE_UPLOAD_BYTES + 1 to enforce size limit safely
    file_bytes = await file.read(MAX_IMAGE_UPLOAD_BYTES + 1)
    if len(file_bytes) > MAX_IMAGE_UPLOAD_BYTES:
        max_mb = round(MAX_IMAGE_UPLOAD_BYTES / (1024 * 1024), 2)
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Uploaded image exceeds the maximum allowed size of {max_mb} MB.",
        )

    is_valid, err_msg, detected_mime = validate_image_upload(
        safe_name, file_bytes, max_bytes=MAX_IMAGE_UPLOAD_BYTES
    )
    if not is_valid:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=err_msg)

    try:
        result = deepfake.analyze_image(file_bytes, filename=safe_name)
    except Exception as exc:
        logger.exception("Deepfake image analysis failed: %s", exc)
        database.save_scan_transaction(
            user_id=current_user["user_id"],
            module_type="deepfake",
            verdict="Analysis Failed",
            risk_score=None,
            model_score=None,
            risk_level="Unavailable",
            analysis_status="failed",
            original_filename=safe_name,
            file_type=detected_mime,
            file_size=len(file_bytes),
            file_data=file_bytes,
            file_hash=compute_sha256(file_bytes),
            analysis_report={"error": "Image detection model execution failed."},
        )
        raise HTTPException(
            status_code=503,
            detail="Image authenticity analysis could not be completed because the deep-learning model is unavailable.",
        )

    full_report = {
        "verdict": result["verdict"],
        "risk_score": result["risk_score"],
        "model_score": result["model_score"],
        "risk_level": result["risk_level"],
        "detected_indicators": result["detected_indicators"],
        "explanation": result["explanation"],
        "scope_notice": result["scope_notice"],
        "scoring_policy": result["scoring_policy"],
        "metadata": result["metadata"],
        "forensic_observations": result["extracted_features"]["forensic_observations"],
        "class_probabilities": result["extracted_features"]["class_probabilities"],
        "file_hash": result["file_hash"],
    }

    scan_id, scan_date = database.save_scan_transaction(
        user_id=current_user["user_id"],
        module_type="deepfake",
        verdict=result["verdict"],
        risk_score=result["risk_score"],
        model_score=result["model_score"],
        risk_level=result["risk_level"],
        analysis_status="completed",
        original_filename=safe_name,
        file_type=detected_mime,
        file_size=len(file_bytes),
        file_data=file_bytes,
        file_hash=result["file_hash"],
        metadata=result["metadata"],
        extracted_features=result["extracted_features"],
        detected_indicators=result["detected_indicators"],
        analysis_report=full_report,
        model_name=result["model_name"],
        model_version=result["model_version"],
        analysis_duration=result["analysis_duration"],
    )

    return {
        "scan_id": scan_id,
        "scan_date": scan_date,
        "analysis_status": "completed",
        "original_filename": safe_name,
        "file_type": detected_mime,
        "file_size": len(file_bytes),
        **result,
    }


@app.post("/api/scan/url")
def api_scan_url(
    payload: UrlScanRequest,
    current_user: dict[str, Any] = Depends(auth.get_current_user),
) -> dict[str, Any]:
    target_url = payload.url.strip()
    if not target_url:
        raise HTTPException(status_code=400, detail="URL cannot be empty.")

    try:
        result = url_scanner.analyze_url(target_url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        logger.exception("URL scan execution failed: %s", exc)
        database.save_scan_transaction(
            user_id=current_user["user_id"],
            module_type="url",
            verdict="Analysis Failed",
            risk_score=None,
            model_score=None,
            risk_level="Unavailable",
            analysis_status="failed",
            file_type="text/uri-list",
            file_size=len(target_url.encode("utf-8")),
            text_content=target_url,
            file_hash=compute_sha256(target_url.encode("utf-8")),
            analysis_report={"error": "URL detection model execution failed."},
        )
        raise HTTPException(
            status_code=503,
            detail="URL analysis could not be completed because the detection model is unavailable.",
        )

    full_report = {
        "url": target_url,
        "verdict": result["verdict"],
        "risk_score": result["risk_score"],
        "model_score": result["model_score"],
        "risk_level": result["risk_level"],
        "detected_indicators": result["detected_indicators"],
        "explanation": result["explanation"],
        "scoring_policy": result["scoring_policy"],
        "metadata": result["metadata"],
        "extracted_features": result["extracted_features"],
    }

    scan_id, scan_date = database.save_scan_transaction(
        user_id=current_user["user_id"],
        module_type="url",
        verdict=result["verdict"],
        risk_score=result["risk_score"],
        model_score=result["model_score"],
        risk_level=result["risk_level"],
        analysis_status="completed",
        file_type="text/uri-list",
        file_size=len(target_url.encode("utf-8")),
        text_content=target_url,
        file_hash=compute_sha256(target_url.encode("utf-8")),
        metadata=result["metadata"],
        extracted_features=result["extracted_features"],
        detected_indicators=result["detected_indicators"],
        analysis_report=full_report,
        model_name=result["model_name"],
        model_version=result["model_version"],
        analysis_duration=result["analysis_duration"],
    )

    return {
        "scan_id": scan_id,
        "scan_date": scan_date,
        "analysis_status": "completed",
        "target": target_url,
        **result,
    }


@app.post("/api/scan/email")
async def api_scan_email(
    request: Request,
    current_user: dict[str, Any] = Depends(auth.get_current_user),
) -> dict[str, Any]:
    """
    Analyze either JSON email fields ({raw_email, headers, body}) or a
    multipart/form-data submission with an optional .eml file upload.
    """
    content_type = (request.headers.get("content-type") or "").lower()
    raw_email: Optional[str] = None
    headers_text: Optional[str] = None
    body_text: Optional[str] = None
    eml_bytes: Optional[bytes] = None
    original_filename: Optional[str] = None
    stored_file_type = "message/rfc822"

    if "multipart/form-data" in content_type:
        form = await request.form()
        uploaded = form.get("file")
        if uploaded is not None and hasattr(uploaded, "read"):
            raw_name = getattr(uploaded, "filename", None) or "uploaded.eml"
            safe_name = sanitize_filename(raw_name)
            if not safe_name.lower().endswith(".eml"):
                raise HTTPException(
                    status_code=400,
                    detail="Only .eml files are supported for email file upload.",
                )
            eml_bytes = await uploaded.read(MAX_EMAIL_UPLOAD_BYTES + 1)
            if len(eml_bytes) > MAX_EMAIL_UPLOAD_BYTES:
                raise HTTPException(
                    status_code=413,
                    detail="Uploaded .eml file exceeds the maximum allowed size.",
                )
            if not eml_bytes:
                raise HTTPException(status_code=400, detail="Uploaded .eml file is empty.")
            original_filename = safe_name
        else:
            raw_email = str(form.get("raw_email") or "").strip() or None
            headers_text = str(form.get("headers") or "").strip() or None
            body_text = str(form.get("body") or "").strip() or None
    else:
        try:
            body_json = await request.json()
        except Exception:
            raise HTTPException(status_code=400, detail="Invalid JSON request body.")
        if not isinstance(body_json, dict):
            raise HTTPException(status_code=400, detail="Invalid JSON request body.")
        raw_email = (body_json.get("raw_email") or "").strip() or None
        headers_text = (body_json.get("headers") or "").strip() or None
        body_text = (body_json.get("body") or "").strip() or None

    combined_text_for_storage: Optional[str] = None
    if eml_bytes is not None:
        raw_bytes_for_hash = eml_bytes
        combined_text_for_storage = eml_bytes.decode("utf-8", errors="replace")[:MAX_TEXT_LENGTH]
    else:
        combined_str = raw_email or (
            f"{headers_text}\n\n{body_text}".strip() if headers_text else (body_text or "")
        )
        if not combined_str:
            raise HTTPException(
                status_code=400,
                detail="Please provide email headers/content or upload a .eml file.",
            )
        if len(combined_str) > MAX_TEXT_LENGTH * 2:
            raise HTTPException(status_code=413, detail="Submitted email content is too large.")
        combined_text_for_storage = combined_str
        raw_bytes_for_hash = combined_str.encode("utf-8")

    file_hash = compute_sha256(raw_bytes_for_hash)

    try:
        result = email_analyzer.analyze_email(
            raw_email=raw_email,
            headers_text=headers_text,
            body_text=body_text,
            eml_bytes=eml_bytes,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        logger.exception("Email analysis failed: %s", exc)
        database.save_scan_transaction(
            user_id=current_user["user_id"],
            module_type="email",
            verdict="Analysis Failed",
            risk_score=None,
            model_score=None,
            risk_level="Unavailable",
            analysis_status="failed",
            original_filename=original_filename,
            file_type=stored_file_type,
            file_size=len(raw_bytes_for_hash),
            file_data=eml_bytes,
            text_content=combined_text_for_storage,
            file_hash=file_hash,
            analysis_report={"error": "Email analysis pipeline execution failed."},
        )
        raise HTTPException(
            status_code=503,
            detail="Email analysis could not be completed because required models are unavailable.",
        )

    full_report = {
        "verdict": result["verdict"],
        "risk_score": result["risk_score"],
        "model_score": result["model_score"],
        "risk_level": result["risk_level"],
        "detected_indicators": result["detected_indicators"],
        "explanation": result["explanation"],
        "scoring_policy": result["scoring_policy"],
        "sender_info": result["metadata"]["sender_info"],
        "authentication_observations": result["metadata"]["authentication_observations"],
        "attachments": result["metadata"]["attachments"],
        "embedded_url_analysis": result["metadata"]["embedded_url_analysis"],
        "extracted_features": result["extracted_features"],
    }

    scan_id, scan_date = database.save_scan_transaction(
        user_id=current_user["user_id"],
        module_type="email",
        verdict=result["verdict"],
        risk_score=result["risk_score"],
        model_score=result["model_score"],
        risk_level=result["risk_level"],
        analysis_status="completed",
        original_filename=original_filename,
        file_type=stored_file_type,
        file_size=len(raw_bytes_for_hash),
        file_data=eml_bytes,
        text_content=combined_text_for_storage,
        file_hash=file_hash,
        metadata=result["metadata"],
        extracted_features=result["extracted_features"],
        detected_indicators=result["detected_indicators"],
        analysis_report=full_report,
        model_name=result["model_name"],
        model_version=result["model_version"],
        analysis_duration=result["analysis_duration"],
    )

    return {
        "scan_id": scan_id,
        "scan_date": scan_date,
        "analysis_status": "completed",
        "original_filename": original_filename,
        "file_hash": file_hash,
        **result,
    }


# ---------------------------------------------------------------------------
# Scan History Endpoints (Authenticated + Strict Ownership Check)
# ---------------------------------------------------------------------------

@app.get("/api/history")
def api_history_list(
    module: Optional[str] = Query(default=None),
    risk_level: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    date_from: Optional[str] = Query(default=None),
    date_to: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    current_user: dict[str, Any] = Depends(auth.get_current_user),
) -> dict[str, Any]:
    scans = database.list_user_scans(
        current_user["user_id"],
        module_type=module,
        risk_level=risk_level,
        search=search,
        date_from=date_from,
        date_to=date_to,
        include_failed=True,
        limit=limit,
        offset=offset,
    )
    return {"scans": scans, "count": len(scans)}


@app.delete("/api/history")
def api_history_clear_all(
    current_user: dict[str, Any] = Depends(auth.get_current_user),
) -> dict[str, Any]:
    deleted_count = database.clear_user_scans(current_user["user_id"])
    return {"status": "cleared", "deleted_count": deleted_count}


@app.get("/api/history/{scan_id}")
def api_history_detail(
    scan_id: int,
    current_user: dict[str, Any] = Depends(auth.get_current_user),
) -> dict[str, Any]:
    detail = database.get_scan_detail(current_user["user_id"], scan_id)
    if not detail:
        raise HTTPException(status_code=404, detail="Scan record not found.")
    return detail


@app.get("/api/history/{scan_id}/file")
def api_history_file(
    scan_id: int,
    download: bool = Query(default=False),
    current_user: dict[str, Any] = Depends(auth.get_current_user),
) -> Response:
    file_rec = database.get_scan_file(current_user["user_id"], scan_id)
    if not file_rec:
        raise HTTPException(status_code=404, detail="No stored file found for this scan record.")

    filename = sanitize_filename(file_rec["original_filename"] or f"scan_{scan_id}.bin")
    mime_type = file_rec["file_type"] or "application/octet-stream"

    # Only allow inline preview for validated JPEG/PNG images; force download for .eml or anything else
    is_safe_image = mime_type in {"image/jpeg", "image/png"}
    disposition = "inline" if (is_safe_image and not download) else "attachment"

    return Response(
        content=file_rec["file_data"],
        media_type=mime_type,
        headers={
            "Content-Disposition": f'{disposition}; filename="{filename}"',
            "X-File-SHA256": file_rec.get("file_hash") or "",
        },
    )


@app.delete("/api/history/{scan_id}")
def api_history_delete(
    scan_id: int,
    current_user: dict[str, Any] = Depends(auth.get_current_user),
) -> dict[str, Any]:
    deleted = database.delete_user_scan(current_user["user_id"], scan_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Scan record not found.")
    return {"status": "deleted", "scan_id": scan_id}


# ---------------------------------------------------------------------------
# Dashboard & Knowledge Graph Endpoints
# ---------------------------------------------------------------------------

@app.get("/api/dashboard")
def api_dashboard(
    current_user: dict[str, Any] = Depends(auth.get_current_user),
) -> dict[str, Any]:
    return database.get_dashboard_stats(current_user["user_id"])


@app.get("/api/graph")
def api_graph(
    module: Optional[str] = Query(default=None),
    risk_level: Optional[str] = Query(default=None),
    scan_id: Optional[int] = Query(default=None),
    limit: int = Query(default=12, ge=1, le=30),
    current_user: dict[str, Any] = Depends(auth.get_current_user),
) -> dict[str, Any]:
    return graph.build_user_knowledge_graph(
        current_user["user_id"],
        module_type=module,
        risk_level=risk_level,
        scan_id=scan_id,
        limit=limit,
    )


@app.get("/api/graph/{module_type}")
def api_graph_by_module(
    module_type: str,
    risk_level: Optional[str] = Query(default=None),
    scan_id: Optional[int] = Query(default=None),
    limit: int = Query(default=12, ge=1, le=30),
    current_user: dict[str, Any] = Depends(auth.get_current_user),
) -> dict[str, Any]:
    """Return an independent Knowledge Graph scoped strictly to one detection module."""
    clean_mod = module_type.strip().lower()
    if clean_mod not in {"phishing", "deepfake", "url", "email"}:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Module must be one of: phishing, deepfake, url, email.",
        )
    return graph.build_user_knowledge_graph(
        current_user["user_id"],
        module_type=clean_mod,
        risk_level=risk_level,
        scan_id=scan_id,
        limit=limit,
    )


# ---------------------------------------------------------------------------
# Explicit Frontend Static Serving (Zero Exposure of Backend / DB / .env)
# ---------------------------------------------------------------------------

def _serve_frontend_file(filename: str) -> FileResponse:
    path = (PROJECT_ROOT / filename).resolve()
    if not path.exists() or path.parent != PROJECT_ROOT.resolve():
        raise HTTPException(status_code=404, detail="Page not found.")
    return FileResponse(path)


@app.get("/", include_in_schema=False)
def serve_index() -> FileResponse:
    return _serve_frontend_file("index.html")


@app.get("/index.html", include_in_schema=False)
def serve_index_html() -> FileResponse:
    return _serve_frontend_file("index.html")


@app.get("/auth.html", include_in_schema=False)
def serve_auth_html() -> FileResponse:
    return _serve_frontend_file("auth.html")


@app.get("/app.html", include_in_schema=False)
def serve_app_html() -> FileResponse:
    return _serve_frontend_file("app.html")


# Mount only public frontend asset directories
for _mount_name in ("css", "js", "assets"):
    _dir: Path = PROJECT_ROOT / _mount_name
    _dir.mkdir(parents=True, exist_ok=True)
    app.mount(f"/{_mount_name}", StaticFiles(directory=str(_dir)), name=_mount_name)
