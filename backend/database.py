"""
SQLite database layer for CyberSentinel AI.

Uses Python's built-in sqlite3 module with:
- Persistent file storage at backend/data/cybersentinel.db
- Foreign key enforcement (PRAGMA foreign_keys = ON)
- Write-Ahead Logging (PRAGMA journal_mode = WAL)
- Parameterized SQL queries
- Atomic transactions for saving scan history, inputs, and results together
"""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Generator, Optional

from backend.config import DEFAULT_DB_PATH, MODELS_DIR


def utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_db_path() -> Path:
    """Resolve current database path (supports DATABASE_PATH or CYBERSENTINEL_DB_PATH overrides)."""
    override = (os.getenv("DATABASE_PATH") or os.getenv("CYBERSENTINEL_DB_PATH") or "").strip()
    if override:
        p = Path(override)
        return p if p.is_absolute() else (Path.cwd() / p)
    return DEFAULT_DB_PATH


def get_connection(db_path: Optional[Path] = None) -> sqlite3.Connection:
    """
    Open a configured SQLite connection with foreign keys, WAL mode,
    row factory, and connection timeout.
    """
    path = db_path or get_db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=30.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA busy_timeout = 30000;")
    return conn


@contextmanager
def db_session(db_path: Optional[Path] = None) -> Generator[sqlite3.Connection, None, None]:
    """Context manager yielding a SQLite connection and closing it cleanly."""
    conn = get_connection(db_path)
    try:
        yield conn
    finally:
        conn.close()


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    user_id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scan_history (
    scan_id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    module_type TEXT NOT NULL,
    verdict TEXT NOT NULL,
    risk_score INTEGER,
    model_score REAL,
    risk_level TEXT NOT NULL,
    analysis_status TEXT NOT NULL DEFAULT 'completed',
    scan_date TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS scan_inputs (
    input_id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL UNIQUE,
    original_filename TEXT,
    file_type TEXT,
    file_size INTEGER,
    file_data BLOB,
    text_content TEXT,
    file_hash TEXT,
    FOREIGN KEY (scan_id) REFERENCES scan_history(scan_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS scan_results (
    result_id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL UNIQUE,
    metadata TEXT,
    extracted_features TEXT,
    detected_indicators TEXT,
    analysis_report TEXT,
    model_name TEXT,
    model_version TEXT,
    analysis_duration REAL,
    FOREIGN KEY (scan_id) REFERENCES scan_history(scan_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS model_metrics (
    metric_id INTEGER PRIMARY KEY AUTOINCREMENT,
    module_type TEXT NOT NULL,
    model_name TEXT NOT NULL,
    model_version TEXT NOT NULL,
    dataset_name TEXT NOT NULL,
    dataset_source TEXT NOT NULL,
    accuracy REAL NOT NULL,
    precision REAL NOT NULL,
    recall REAL NOT NULL,
    f1_score REAL NOT NULL,
    false_positive_rate REAL NOT NULL,
    false_negative_rate REAL NOT NULL,
    confusion_matrix TEXT NOT NULL,
    evaluation_date TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
CREATE INDEX IF NOT EXISTS idx_scan_history_user_date ON scan_history(user_id, scan_date DESC);
CREATE INDEX IF NOT EXISTS idx_scan_history_module ON scan_history(user_id, module_type);
CREATE INDEX IF NOT EXISTS idx_scan_history_risk ON scan_history(user_id, risk_level);
CREATE INDEX IF NOT EXISTS idx_scan_inputs_scan_id ON scan_inputs(scan_id);
CREATE INDEX IF NOT EXISTS idx_scan_results_scan_id ON scan_results(scan_id);
CREATE INDEX IF NOT EXISTS idx_model_metrics_module ON model_metrics(module_type, evaluation_date DESC);
"""


USER_MIGRATION_COLUMNS: list[tuple[str, str]] = [
    ("phone", "TEXT DEFAULT ''"),
    ("bio", "TEXT DEFAULT ''"),
    ("account_type", "TEXT NOT NULL DEFAULT 'Individual'"),
    ("university_name", "TEXT DEFAULT ''"),
    ("course_degree", "TEXT DEFAULT ''"),
    ("university_email", "TEXT DEFAULT ''"),
    ("graduation_year", "TEXT DEFAULT ''"),
    ("student_verification_status", "TEXT NOT NULL DEFAULT 'not_submitted'"),
    ("subscription_plan", "TEXT NOT NULL DEFAULT 'Free'"),
    ("trial_start_date", "TEXT"),
    ("trial_expiration_date", "TEXT"),
    ("profile_photo", "BLOB"),
    ("profile_photo_mime", "TEXT"),
    ("profile_banner", "BLOB"),
    ("profile_banner_mime", "TEXT"),
]


def _migrate_users_table(conn: sqlite3.Connection) -> None:
    """
    Safely add profile, student education, and subscription columns to existing
    users tables without dropping or overwriting existing records.
    """
    existing = {
        row["name"]
        for row in conn.execute("PRAGMA table_info(users);").fetchall()
    }
    for col_name, col_def in USER_MIGRATION_COLUMNS:
        if col_name not in existing:
            conn.execute(f"ALTER TABLE users ADD COLUMN {col_name} {col_def};")


def _seed_evaluated_metrics_if_empty(conn: sqlite3.Connection) -> None:
    """
    On first boot with a brand-new persistent volume (e.g. Railway /data/cybersentinel.db),
    seed model_metrics from the genuinely evaluated offline snapshot `evaluated_metrics.json`
    ONLY when model_metrics is empty. Never overwrites existing records or retrains models.
    """
    count = conn.execute("SELECT COUNT(*) FROM model_metrics").fetchone()[0]
    if count > 0:
        return
    seed_file = MODELS_DIR / "evaluated_metrics.json"
    if not seed_file.exists():
        return
    try:
        items = json.loads(seed_file.read_text(encoding="utf-8"))
        if not isinstance(items, list):
            return
        for m in items:
            cm = m.get("confusion_matrix")
            cm_str = cm if isinstance(cm, str) else json.dumps(cm or {}, ensure_ascii=False)
            conn.execute(
                """
                INSERT INTO model_metrics (
                    module_type, model_name, model_version, dataset_name, dataset_source,
                    accuracy, precision, recall, f1_score, false_positive_rate,
                    false_negative_rate, confusion_matrix, evaluation_date
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    m["module_type"],
                    m["model_name"],
                    m["model_version"],
                    m["dataset_name"],
                    m["dataset_source"],
                    float(m["accuracy"]),
                    float(m["precision"]),
                    float(m["recall"]),
                    float(m["f1_score"]),
                    float(m["false_positive_rate"]),
                    float(m["false_negative_rate"]),
                    cm_str,
                    m.get("evaluation_date") or utc_now_iso(),
                ),
            )
    except Exception:
        pass


def init_db(db_path: Optional[Path] = None) -> Path:
    """
    Initialize all tables and indexes if they do not exist, and run safe
    additive migrations. Never drops or overwrites existing records on restart.
    """
    path = db_path or get_db_path()
    with db_session(path) as conn:
        conn.executescript(SCHEMA_SQL)
        _migrate_users_table(conn)
        _seed_evaluated_metrics_if_empty(conn)
        conn.commit()
    return path


def _safe_json_dumps(value: Any) -> Optional[str]:
    if value is None:
        return None
    return json.dumps(value, ensure_ascii=False)


def _safe_json_loads(value: Optional[str], default: Any = None) -> Any:
    if not value:
        return default
    try:
        return json.loads(value)
    except (ValueError, TypeError):
        return default


# ---------------------------------------------------------------------------
# User Operations
# ---------------------------------------------------------------------------

def _public_user_dict(row: sqlite3.Row) -> dict[str, Any]:
    """Build a safe public user profile dictionary (never exposes password_hash or raw BLOB)."""
    d = dict(row)
    return {
        "user_id": d["user_id"],
        "name": d["name"],
        "email": d["email"],
        "created_at": d["created_at"],
        "phone": d.get("phone") or "",
        "bio": d.get("bio") or "",
        "account_type": d.get("account_type") or "Individual",
        "university_name": d.get("university_name") or "",
        "course_degree": d.get("course_degree") or "",
        "university_email": d.get("university_email") or "",
        "graduation_year": d.get("graduation_year") or "",
        "student_verification_status": d.get("student_verification_status") or "not_submitted",
        "subscription_plan": d.get("subscription_plan") or "Free",
        "trial_start_date": d.get("trial_start_date"),
        "trial_expiration_date": d.get("trial_expiration_date"),
        "has_profile_photo": bool(d.get("has_profile_photo", 0)),
        "has_profile_banner": bool(d.get("has_profile_banner", 0)),
    }


def create_user(name: str, email: str, password_hash: str) -> dict[str, Any]:
    """Insert a new user record and return its public fields."""
    created_at = utc_now_iso()
    normalized_email = email.strip().lower()
    with db_session() as conn:
        with conn:
            cur = conn.execute(
                """
                INSERT INTO users (name, email, password_hash, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (name.strip(), normalized_email, password_hash, created_at),
            )
            user_id = int(cur.lastrowid)
    user = get_user_by_id(user_id)
    assert user is not None
    return user


def get_user_by_email(email: str) -> Optional[dict[str, Any]]:
    """Fetch a user row including password_hash for authentication."""
    normalized_email = email.strip().lower()
    with db_session() as conn:
        row = conn.execute(
            """
            SELECT
                user_id, name, email, password_hash, created_at,
                phone, bio, account_type, university_name, course_degree,
                university_email, graduation_year, student_verification_status,
                subscription_plan, trial_start_date, trial_expiration_date,
                CASE WHEN profile_photo IS NOT NULL THEN 1 ELSE 0 END AS has_profile_photo,
                CASE WHEN profile_banner IS NOT NULL THEN 1 ELSE 0 END AS has_profile_banner
            FROM users WHERE email = ?
            """,
            (normalized_email,),
        ).fetchone()
    return dict(row) if row else None


def get_user_by_id(user_id: int) -> Optional[dict[str, Any]]:
    """Fetch safe public user profile by user_id."""
    with db_session() as conn:
        row = conn.execute(
            """
            SELECT
                user_id, name, email, created_at,
                phone, bio, account_type, university_name, course_degree,
                university_email, graduation_year, student_verification_status,
                subscription_plan, trial_start_date, trial_expiration_date,
                CASE WHEN profile_photo IS NOT NULL THEN 1 ELSE 0 END AS has_profile_photo,
                CASE WHEN profile_banner IS NOT NULL THEN 1 ELSE 0 END AS has_profile_banner
            FROM users WHERE user_id = ?
            """,
            (user_id,),
        ).fetchone()
    return _public_user_dict(row) if row else None


def update_user_profile(
    user_id: int,
    *,
    name: str,
    phone: str = "",
    bio: str = "",
    account_type: str = "Individual",
    university_name: str = "",
    course_degree: str = "",
    university_email: str = "",
    graduation_year: str = "",
) -> Optional[dict[str, Any]]:
    """Update editable user profile and optional student education fields."""
    current = get_user_by_id(user_id)
    if not current:
        return None

    clean_uni_email = university_email.strip().lower()
    prev_uni_email = (current.get("university_email") or "").strip().lower()
    verif_status = current.get("student_verification_status") or "not_submitted"

    if account_type != "Student":
        # Preserve prior trial info if any, but do not claim verification for empty email
        if not clean_uni_email:
            verif_status = "not_submitted"
    else:
        # Changing or submitting a university email marks it submitted (NEVER auto-verified)
        if clean_uni_email and clean_uni_email != prev_uni_email:
            verif_status = "submitted_pending_review"
        elif not clean_uni_email:
            verif_status = "not_submitted"

    with db_session() as conn:
        with conn:
            conn.execute(
                """
                UPDATE users
                SET name = ?, phone = ?, bio = ?, account_type = ?,
                    university_name = ?, course_degree = ?, university_email = ?,
                    graduation_year = ?, student_verification_status = ?
                WHERE user_id = ?
                """,
                (
                    name.strip(),
                    phone.strip(),
                    bio.strip(),
                    account_type,
                    university_name.strip(),
                    course_degree.strip(),
                    clean_uni_email,
                    graduation_year.strip(),
                    verif_status,
                    user_id,
                ),
            )
    return get_user_by_id(user_id)


def update_user_password(user_id: int, new_password_hash: str) -> bool:
    """Persist a newly hashed Argon2 password."""
    with db_session() as conn:
        with conn:
            cur = conn.execute(
                "UPDATE users SET password_hash = ? WHERE user_id = ?",
                (new_password_hash, user_id),
            )
            return cur.rowcount > 0


def save_user_profile_photo(user_id: int, photo_bytes: bytes, mime_type: str) -> bool:
    """Store validated user profile photograph as a SQLite BLOB."""
    with db_session() as conn:
        with conn:
            cur = conn.execute(
                "UPDATE users SET profile_photo = ?, profile_photo_mime = ? WHERE user_id = ?",
                (sqlite3.Binary(photo_bytes), mime_type, user_id),
            )
            return cur.rowcount > 0


def get_user_profile_photo(user_id: int) -> Optional[dict[str, Any]]:
    """Retrieve stored profile photo bytes and MIME type."""
    with db_session() as conn:
        row = conn.execute(
            "SELECT profile_photo, profile_photo_mime FROM users WHERE user_id = ? AND profile_photo IS NOT NULL",
            (user_id,),
        ).fetchone()
    if not row:
        return None
    data = row["profile_photo"]
    if isinstance(data, memoryview):
        data = bytes(data)
    return {"data": data, "mime_type": row["profile_photo_mime"] or "image/jpeg"}


def delete_user_profile_photo(user_id: int) -> bool:
    """Clear stored profile photograph so the UI falls back to initials."""
    with db_session() as conn:
        with conn:
            cur = conn.execute(
                "UPDATE users SET profile_photo = NULL, profile_photo_mime = NULL WHERE user_id = ?",
                (user_id,),
            )
            return cur.rowcount > 0


def save_user_profile_banner(user_id: int, banner_bytes: bytes, mime_type: str) -> bool:
    """Store validated user profile background/cover image as a SQLite BLOB."""
    with db_session() as conn:
        with conn:
            cur = conn.execute(
                "UPDATE users SET profile_banner = ?, profile_banner_mime = ? WHERE user_id = ?",
                (sqlite3.Binary(banner_bytes), mime_type, user_id),
            )
            return cur.rowcount > 0


def get_user_profile_banner(user_id: int) -> Optional[dict[str, Any]]:
    """Retrieve stored profile background/cover image bytes and MIME type."""
    with db_session() as conn:
        row = conn.execute(
            "SELECT profile_banner, profile_banner_mime FROM users WHERE user_id = ? AND profile_banner IS NOT NULL",
            (user_id,),
        ).fetchone()
    if not row:
        return None
    data = row["profile_banner"]
    if isinstance(data, memoryview):
        data = bytes(data)
    return {"data": data, "mime_type": row["profile_banner_mime"] or "image/jpeg"}


def delete_user_profile_banner(user_id: int) -> bool:
    """Clear stored profile background/cover image."""
    with db_session() as conn:
        with conn:
            cur = conn.execute(
                "UPDATE users SET profile_banner = NULL, profile_banner_mime = NULL WHERE user_id = ?",
                (user_id,),
            )
            return cur.rowcount > 0


def update_user_subscription(
    user_id: int,
    *,
    subscription_plan: str,
    student_verification_status: Optional[str] = None,
    trial_start_date: Optional[str] = None,
    trial_expiration_date: Optional[str] = None,
    university_name: Optional[str] = None,
    course_degree: Optional[str] = None,
    university_email: Optional[str] = None,
    graduation_year: Optional[str] = None,
    account_type: Optional[str] = None,
) -> Optional[dict[str, Any]]:
    """Update subscription plan and optional student trial metadata in SQLite."""
    current = get_user_by_id(user_id)
    if not current:
        return None

    with db_session() as conn:
        with conn:
            conn.execute(
                """
                UPDATE users
                SET subscription_plan = ?,
                    student_verification_status = ?,
                    trial_start_date = ?,
                    trial_expiration_date = ?,
                    university_name = ?,
                    course_degree = ?,
                    university_email = ?,
                    graduation_year = ?,
                    account_type = ?
                WHERE user_id = ?
                """,
                (
                    subscription_plan,
                    student_verification_status
                    if student_verification_status is not None
                    else current["student_verification_status"],
                    trial_start_date if trial_start_date is not None else current["trial_start_date"],
                    trial_expiration_date
                    if trial_expiration_date is not None
                    else current["trial_expiration_date"],
                    university_name.strip()
                    if university_name is not None
                    else current["university_name"],
                    course_degree.strip()
                    if course_degree is not None
                    else current["course_degree"],
                    university_email.strip().lower()
                    if university_email is not None
                    else current["university_email"],
                    graduation_year.strip()
                    if graduation_year is not None
                    else current["graduation_year"],
                    account_type if account_type is not None else current["account_type"],
                    user_id,
                ),
            )
    return get_user_by_id(user_id)


# ---------------------------------------------------------------------------
# Atomic Scan Persistence Operations
# ---------------------------------------------------------------------------

def save_scan_transaction(
    *,
    user_id: int,
    module_type: str,
    verdict: str,
    risk_score: Optional[int],
    model_score: Optional[float],
    risk_level: str,
    analysis_status: str,
    original_filename: Optional[str] = None,
    file_type: Optional[str] = None,
    file_size: Optional[int] = None,
    file_data: Optional[bytes] = None,
    text_content: Optional[str] = None,
    file_hash: Optional[str] = None,
    metadata: Any = None,
    extracted_features: Any = None,
    detected_indicators: Optional[list[str]] = None,
    analysis_report: Any = None,
    model_name: Optional[str] = None,
    model_version: Optional[str] = None,
    analysis_duration: Optional[float] = None,
    scan_date: Optional[str] = None,
) -> tuple[int, str]:
    """
    Save scan_history, scan_inputs, and scan_results in a single SQLite transaction.
    Returns (scan_id, scan_date).
    """
    timestamp = scan_date or utc_now_iso()
    with db_session() as conn:
        with conn:
            cur = conn.execute(
                """
                INSERT INTO scan_history (
                    user_id, module_type, verdict, risk_score,
                    model_score, risk_level, analysis_status, scan_date
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    user_id,
                    module_type,
                    verdict,
                    risk_score,
                    model_score,
                    risk_level,
                    analysis_status,
                    timestamp,
                ),
            )
            scan_id = int(cur.lastrowid)

            conn.execute(
                """
                INSERT INTO scan_inputs (
                    scan_id, original_filename, file_type, file_size,
                    file_data, text_content, file_hash
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    original_filename,
                    file_type,
                    file_size,
                    sqlite3.Binary(file_data) if file_data is not None else None,
                    text_content,
                    file_hash,
                ),
            )

            conn.execute(
                """
                INSERT INTO scan_results (
                    scan_id, metadata, extracted_features, detected_indicators,
                    analysis_report, model_name, model_version, analysis_duration
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    _safe_json_dumps(metadata),
                    _safe_json_dumps(extracted_features),
                    _safe_json_dumps(detected_indicators or []),
                    _safe_json_dumps(analysis_report),
                    model_name,
                    model_version,
                    analysis_duration,
                ),
            )
    return scan_id, timestamp


def _build_safe_preview(module_type: str, filename: Optional[str], text_content: Optional[str]) -> str:
    """
    Build a concise, privacy-conscious preview string for history tables and dashboard.
    Avoids exposing full private email bodies or sensitive text in list previews.
    """
    if filename:
        return filename[:80]
    if not text_content:
        return "Submitted input"
    clean = " ".join(text_content.strip().split())
    if module_type == "url":
        return clean[:90] + ("..." if len(clean) > 90 else "")
    if module_type == "email":
        # Show subject line only if present, otherwise short masked snippet
        for line in text_content.splitlines():
            if line.lower().startswith("subject:"):
                subj = line.split(":", 1)[1].strip()
                return f"Subject: {subj[:70]}" + ("..." if len(subj) > 70 else "")
        return "Email submission (" + str(len(text_content)) + " chars)"
    return clean[:75] + ("..." if len(clean) > 75 else "")


ACTIVITY_LABELS = {
    "phishing": "Phishing message analysis",
    "deepfake": "Image authenticity check",
    "url": "Website URL analysis",
    "email": "Email security report",
}


def _build_privacy_safe_activity_title(module_type: str, scan_id: int) -> str:
    """Generate a readable sidebar activity title without exposing private text, emails, or URLs."""
    base = ACTIVITY_LABELS.get(module_type, "Security analysis")
    return f"{base} #{scan_id}"


def list_user_scans(
    user_id: int,
    *,
    module_type: Optional[str] = None,
    risk_level: Optional[str] = None,
    search: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    include_failed: bool = True,
    limit: int = 100,
    offset: int = 0,
) -> list[dict[str, Any]]:
    """Return scan history summaries owned by the given user."""
    query = [
        """
        SELECT
            h.scan_id, h.user_id, h.module_type, h.verdict,
            h.risk_score, h.model_score, h.risk_level,
            h.analysis_status, h.scan_date,
            i.original_filename, i.file_type, i.file_size,
            i.text_content, i.file_hash,
            CASE WHEN i.file_data IS NOT NULL THEN 1 ELSE 0 END AS has_file,
            r.model_name, r.model_version, r.analysis_duration,
            r.detected_indicators
        FROM scan_history h
        LEFT JOIN scan_inputs i ON i.scan_id = h.scan_id
        LEFT JOIN scan_results r ON r.scan_id = h.scan_id
        WHERE h.user_id = ?
        """
    ]
    params: list[Any] = [user_id]

    if not include_failed:
        query.append("AND h.analysis_status = 'completed'")
    if module_type:
        query.append("AND h.module_type = ?")
        params.append(module_type.strip().lower())
    if risk_level:
        query.append("AND LOWER(h.risk_level) = LOWER(?)")
        params.append(risk_level.strip())
    if date_from:
        query.append("AND substr(h.scan_date, 1, 10) >= ?")
        params.append(date_from.strip()[:10])
    if date_to:
        query.append("AND substr(h.scan_date, 1, 10) <= ?")
        params.append(date_to.strip()[:10])
    if search:
        like_term = f"%{search.strip()}%"
        query.append(
            """
            AND (
                COALESCE(i.original_filename, '') LIKE ?
                OR COALESCE(i.text_content, '') LIKE ?
                OR COALESCE(h.verdict, '') LIKE ?
                OR COALESCE(h.module_type, '') LIKE ?
                OR COALESCE(r.detected_indicators, '') LIKE ?
            )
            """
        )
        params.extend([like_term] * 5)

    query.append("ORDER BY h.scan_date DESC, h.scan_id DESC LIMIT ? OFFSET ?")
    params.extend([limit, offset])

    with db_session() as conn:
        rows = conn.execute("\n".join(query), params).fetchall()

    results: list[dict[str, Any]] = []
    for row in rows:
        item = dict(row)
        item["activity_title"] = _build_privacy_safe_activity_title(
            item["module_type"], int(item["scan_id"])
        )
        item["input_preview"] = _build_safe_preview(
            item["module_type"], item.get("original_filename"), item.get("text_content")
        )
        item["has_file"] = bool(item["has_file"])
        item["detected_indicators"] = _safe_json_loads(item.get("detected_indicators"), [])
        item.pop("text_content", None)
        results.append(item)
    return results


def clear_user_scans(user_id: int) -> int:
    """Delete all scan history records owned by the user (cascades to inputs and results)."""
    with db_session() as conn:
        with conn:
            cur = conn.execute("DELETE FROM scan_history WHERE user_id = ?", (user_id,))
            return int(cur.rowcount)


def get_scan_detail(user_id: int, scan_id: int) -> Optional[dict[str, Any]]:
    """Retrieve a complete stored scan report, verifying record ownership."""
    with db_session() as conn:
        row = conn.execute(
            """
            SELECT
                h.scan_id, h.user_id, h.module_type, h.verdict,
                h.risk_score, h.model_score, h.risk_level,
                h.analysis_status, h.scan_date,
                i.original_filename, i.file_type, i.file_size,
                i.text_content, i.file_hash,
                CASE WHEN i.file_data IS NOT NULL THEN 1 ELSE 0 END AS has_file,
                r.metadata, r.extracted_features, r.detected_indicators,
                r.analysis_report, r.model_name, r.model_version, r.analysis_duration
            FROM scan_history h
            LEFT JOIN scan_inputs i ON i.scan_id = h.scan_id
            LEFT JOIN scan_results r ON r.scan_id = h.scan_id
            WHERE h.scan_id = ? AND h.user_id = ?
            """,
            (scan_id, user_id),
        ).fetchone()

    if not row:
        return None

    item = dict(row)
    item["has_file"] = bool(item["has_file"])
    item["metadata"] = _safe_json_loads(item.get("metadata"), {})
    item["extracted_features"] = _safe_json_loads(item.get("extracted_features"), {})
    item["detected_indicators"] = _safe_json_loads(item.get("detected_indicators"), [])
    item["analysis_report"] = _safe_json_loads(item.get("analysis_report"), {})
    item["input_preview"] = _build_safe_preview(
        item["module_type"], item.get("original_filename"), item.get("text_content")
    )
    return item


def get_scan_file(user_id: int, scan_id: int) -> Optional[dict[str, Any]]:
    """Retrieve stored binary file BLOB and metadata for an owned scan."""
    with db_session() as conn:
        row = conn.execute(
            """
            SELECT
                i.original_filename, i.file_type, i.file_size,
                i.file_data, i.file_hash, h.module_type
            FROM scan_history h
            INNER JOIN scan_inputs i ON i.scan_id = h.scan_id
            WHERE h.scan_id = ? AND h.user_id = ? AND i.file_data IS NOT NULL
            """,
            (scan_id, user_id),
        ).fetchone()
    if not row:
        return None
    data = dict(row)
    if isinstance(data["file_data"], memoryview):
        data["file_data"] = bytes(data["file_data"])
    return data


def delete_user_scan(user_id: int, scan_id: int) -> bool:
    """Delete an owned scan record (cascades to scan_inputs and scan_results)."""
    with db_session() as conn:
        with conn:
            cur = conn.execute(
                "DELETE FROM scan_history WHERE scan_id = ? AND user_id = ?",
                (scan_id, user_id),
            )
            return cur.rowcount > 0


# ---------------------------------------------------------------------------
# Dashboard Statistics (Strictly Computed From Real SQLite Records)
# ---------------------------------------------------------------------------

def get_dashboard_stats(user_id: int) -> dict[str, Any]:
    """Compute dashboard summary statistics for the authenticated user."""
    with db_session() as conn:
        rows = conn.execute(
            """
            SELECT module_type, risk_level, analysis_status
            FROM scan_history
            WHERE user_id = ?
            """,
            (user_id,),
        ).fetchall()

    completed = [r for r in rows if r["analysis_status"] == "completed"]
    failed_count = sum(1 for r in rows if r["analysis_status"] != "completed")

    low_count = sum(1 for r in completed if r["risk_level"] == "Low detected risk")
    suspicious_count = sum(1 for r in completed if r["risk_level"] == "Suspicious")
    high_count = sum(1 for r in completed if r["risk_level"] == "High risk")
    uncertain_count = sum(1 for r in completed if r["risk_level"] == "Uncertain")

    by_module = {
        "phishing": 0,
        "deepfake": 0,
        "url": 0,
        "email": 0,
    }
    for r in completed:
        mt = r["module_type"]
        if mt in by_module:
            by_module[mt] += 1

    recent_scans = list_user_scans(user_id, include_failed=True, limit=8)

    return {
        "kpis": {
            "total_completed_scans": len(completed),
            "low_risk_scans": low_count,
            "suspicious_scans": suspicious_count,
            "high_risk_scans": high_count,
            "uncertain_scans": uncertain_count,
            "failed_scans": failed_count,
        },
        "by_module": by_module,
        "risk_distribution": {
            "Low detected risk": low_count,
            "Suspicious": suspicious_count,
            "High risk": high_count,
            "Uncertain": uncertain_count,
        },
        "recent_scans": recent_scans,
    }


# ---------------------------------------------------------------------------
# Model Evaluation Metrics Persistence
# ---------------------------------------------------------------------------

def save_model_metric(
    *,
    module_type: str,
    model_name: str,
    model_version: str,
    dataset_name: str,
    dataset_source: str,
    accuracy: float,
    precision: float,
    recall: float,
    f1_score: float,
    false_positive_rate: float,
    false_negative_rate: float,
    confusion_matrix: Any,
    evaluation_date: Optional[str] = None,
) -> int:
    """Store genuine model evaluation metrics in SQLite."""
    ts = evaluation_date or utc_now_iso()
    with db_session() as conn:
        with conn:
            cur = conn.execute(
                """
                INSERT INTO model_metrics (
                    module_type, model_name, model_version, dataset_name,
                    dataset_source, accuracy, precision, recall, f1_score,
                    false_positive_rate, false_negative_rate, confusion_matrix,
                    evaluation_date
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    module_type,
                    model_name,
                    model_version,
                    dataset_name,
                    dataset_source,
                    float(accuracy),
                    float(precision),
                    float(recall),
                    float(f1_score),
                    float(false_positive_rate),
                    float(false_negative_rate),
                    _safe_json_dumps(confusion_matrix),
                    ts,
                ),
            )
            return int(cur.lastrowid)


def get_latest_model_metrics() -> list[dict[str, Any]]:
    """Return the most recent evaluation metric record for each module."""
    with db_session() as conn:
        rows = conn.execute(
            """
            SELECT m.*
            FROM model_metrics m
            INNER JOIN (
                SELECT module_type, MAX(metric_id) AS max_id
                FROM model_metrics
                GROUP BY module_type
            ) latest ON m.metric_id = latest.max_id
            ORDER BY m.module_type ASC
            """
        ).fetchall()

    output: list[dict[str, Any]] = []
    for row in rows:
        item = dict(row)
        item["confusion_matrix"] = _safe_json_loads(item.get("confusion_matrix"), {})
        output.append(item)
    return output


def get_all_model_metrics() -> list[dict[str, Any]]:
    """Return all recorded model evaluation rows ordered newest first."""
    with db_session() as conn:
        rows = conn.execute(
            "SELECT * FROM model_metrics ORDER BY metric_id DESC"
        ).fetchall()
    output: list[dict[str, Any]] = []
    for row in rows:
        item = dict(row)
        item["confusion_matrix"] = _safe_json_loads(item.get("confusion_matrix"), {})
        output.append(item)
    return output
