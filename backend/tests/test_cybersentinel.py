"""
Comprehensive automated test suite for CyberSentinel AI.

Covers:
- Authentication (register, login, invalid credentials, protected routes)
- All four detection modules (Phishing, Deepfake, URL, Email)
- Image validation (invalid signatures, unsupported types, oversize uploads) & EXIF/GPS privacy
- Persistent SQLite storage, restart survival, scan history search/filter, report & file retrieval, deletion
- Dashboard statistics accuracy
- Database-driven Knowledge Graph generation & filtering
- Strict multi-user authorization & ownership isolation
- SQLite backup & restore
- API error handling & route exposure security
- Offline model loading verification
"""

from __future__ import annotations

import io
import sqlite3
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from PIL import Image

import backup
from backend import database
from backend.security import auth_rate_limiter, compute_sha256


def _make_jpeg_with_exif_and_gps() -> bytes:
    """Create a valid RGB JPEG image containing camera EXIF metadata and a GPS tag."""
    img = Image.new("RGB", (256, 256), color=(90, 140, 190))
    exif = img.getexif()
    exif[271] = "TestCameraCorp"        # Make
    exif[272] = "Model-X100"            # Model
    exif[305] = "UnitTestCameraFW 1.0"  # Software
    exif[306] = "2026:03:15 10:20:30"   # DateTime
    exif[274] = 1                       # Orientation
    # Include a GPSInfo IFD to verify GPS coordinates are stripped from ordinary reports
    exif[34853] = {1: "N", 2: (37.0, 46.0, 0.0)}
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=92, exif=exif.tobytes())
    return buf.getvalue()


def _make_png_bytes() -> bytes:
    img = Image.new("RGB", (224, 224), color=(210, 120, 75))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _auth_header(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


# ---------------------------------------------------------------------------
# 1. System Health, Static Security & Auth Tests
# ---------------------------------------------------------------------------

def test_health_and_public_routes(client: TestClient) -> None:
    res = client.get("/api/health")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "ok"
    assert body["database"] == "connected"

    # Frontend pages served cleanly
    for page in ("/", "/index.html", "/auth.html", "/app.html"):
        r = client.get(page)
        assert r.status_code == 200

    # Sensitive internal files MUST NOT be publicly exposed
    for forbidden in ("/backend/database.py", "/.env", "/backend/data/cybersentinel.db", "/backup.py"):
        r = client.get(forbidden)
        assert r.status_code == 404


def test_protected_endpoints_require_auth(client: TestClient) -> None:
    for method, path in (
        ("GET", "/api/auth/me"),
        ("GET", "/api/dashboard"),
        ("GET", "/api/history"),
        ("GET", "/api/graph"),
        ("POST", "/api/scan/phishing"),
        ("POST", "/api/scan/url"),
        ("POST", "/api/scan/email"),
    ):
        resp = client.request(method, path)
        assert resp.status_code == 401

    # Forged / invalid JWT rejected
    bad_resp = client.get("/api/auth/me", headers=_auth_header("not.a.valid.jwt"))
    assert bad_resp.status_code == 401


def test_registration_login_and_invalid_credentials(client: TestClient) -> None:
    auth_rate_limiter.reset()

    # Weak password rejected
    weak = client.post(
        "/api/auth/register",
        json={"name": "Alice Analyst", "email": "alice@test.local", "password": "onlyletters"},
    )
    assert weak.status_code == 400

    # Valid registration
    reg = client.post(
        "/api/auth/register",
        json={"name": "Alice Analyst", "email": "alice@test.local", "password": "SecurePassword123"},
    )
    assert reg.status_code == 201
    reg_data = reg.json()
    assert "token" in reg_data
    assert reg_data["user"]["email"] == "alice@test.local"

    # Duplicate email conflict
    dup = client.post(
        "/api/auth/register",
        json={"name": "Alice Dup", "email": "alice@test.local", "password": "SecurePassword123"},
    )
    assert dup.status_code == 409

    # Invalid login credentials
    bad_login = client.post(
        "/api/auth/login",
        json={"email": "alice@test.local", "password": "WrongPassword999"},
    )
    assert bad_login.status_code == 401

    # Valid login
    good_login = client.post(
        "/api/auth/login",
        json={"email": "alice@test.local", "password": "SecurePassword123"},
    )
    assert good_login.status_code == 200
    token = good_login.json()["token"]

    # Profile endpoint works with JWT
    me = client.get("/api/auth/me", headers=_auth_header(token))
    assert me.status_code == 200
    assert me.json()["user"]["name"] == "Alice Analyst"

    # Empty dashboard and empty graph for brand-new user
    dash = client.get("/api/dashboard", headers=_auth_header(token)).json()
    assert dash["kpis"]["total_completed_scans"] == 0
    assert dash["recent_scans"] == []

    graph_empty = client.get("/api/graph", headers=_auth_header(token)).json()
    assert graph_empty["empty"] is True
    assert "No scan data available" in graph_empty["message"]
    assert graph_empty["nodes"] == []
    assert graph_empty["edges"] == []


# ---------------------------------------------------------------------------
# 2. All Four Detection Modules + Persistence + History + Graph + Isolation
# ---------------------------------------------------------------------------

def test_full_detection_history_graph_and_isolation_flow(
    client: TestClient, isolated_db_path: Path
) -> None:
    auth_rate_limiter.reset()

    # Login as Alice
    alice_token = client.post(
        "/api/auth/login",
        json={"email": "alice@test.local", "password": "SecurePassword123"},
    ).json()["token"]
    alice_headers = _auth_header(alice_token)

    # Register second user Bob for ownership isolation tests
    bob_token = client.post(
        "/api/auth/register",
        json={"name": "Bob Reviewer", "email": "bob@test.local", "password": "BobPassword456"},
    ).json()["token"]
    bob_headers = _auth_header(bob_token)

    # --- MODULE 1: Phishing Detection ---
    phish_resp = client.post(
        "/api/scan/phishing",
        headers=alice_headers,
        json={
            "sender": "security-alert@paypa1-verify.xyz",
            "text": (
                "URGENT ACTION REQUIRED: Your bank account has been suspended due to unusual activity. "
                "Verify your password and OTP immediately within 24 hours at http://192.168.10.5/login"
            ),
        },
    )
    assert phish_resp.status_code == 200
    phish_data = phish_resp.json()
    assert phish_data["analysis_status"] == "completed"
    assert phish_data["module_type"] == "phishing"
    assert 0.0 <= phish_data["model_score"] <= 1.0
    assert 0 <= phish_data["risk_score"] <= 100
    assert phish_data["risk_level"] in {"Low detected risk", "Suspicious", "High risk", "Uncertain"}
    assert len(phish_data["detected_indicators"]) >= 1
    phish_scan_id = phish_data["scan_id"]

    # Legitimate message check
    legit_resp = client.post(
        "/api/scan/phishing",
        headers=alice_headers,
        json={
            "text": "Hi team, please find attached the meeting agenda for Thursday afternoon in Conference Room B. Let me know if you have updates.",
        },
    )
    assert legit_resp.status_code == 200
    assert legit_resp.json()["scan_id"] != phish_scan_id

    # --- MODULE 2: Deepfake Detection (Valid JPEG + EXIF/GPS + Valid PNG + Invalid Uploads) ---
    jpeg_bytes = _make_jpeg_with_exif_and_gps()
    jpeg_sha = compute_sha256(jpeg_bytes)
    df_resp = client.post(
        "/api/scan/deepfake",
        headers=alice_headers,
        files={"file": ("sample_photo.jpg", jpeg_bytes, "image/jpeg")},
    )
    assert df_resp.status_code == 200
    df_data = df_resp.json()
    assert df_data["verdict"] in {
        "Likely real photograph",
        "Likely AI-generated image",
        "Uncertain",
    }
    assert df_data["file_hash"] == jpeg_sha
    assert df_data["metadata"]["camera_manufacturer"] == "TestCameraCorp"
    assert df_data["metadata"]["camera_model"] == "Model-X100"
    assert "GPS coordinates" in df_data["metadata"]["gps_privacy_notice"]
    assert "37" not in str(df_data["metadata"])  # GPS coordinates never exposed
    assert df_data["extracted_features"]["forensic_observations"]["error_level_analysis"]["applicable"] is True
    df_scan_id = df_data["scan_id"]

    # PNG image upload (ELA should gracefully report not applicable)
    png_bytes = _make_png_bytes()
    png_resp = client.post(
        "/api/scan/deepfake",
        headers=alice_headers,
        files={"file": ("sample_graphic.png", png_bytes, "image/png")},
    )
    assert png_resp.status_code == 200
    assert png_resp.json()["extracted_features"]["forensic_observations"]["error_level_analysis"]["applicable"] is False

    # Invalid image uploads rejected safely
    fake_sig = client.post(
        "/api/scan/deepfake",
        headers=alice_headers,
        files={"file": ("spoofed.jpg", b"not-actually-a-jpeg-image", "image/jpeg")},
    )
    assert fake_sig.status_code == 400

    bad_ext = client.post(
        "/api/scan/deepfake",
        headers=alice_headers,
        files={"file": ("clip.mp4", b"\x00\x00\x00\x18ftypmp42", "video/mp4")},
    )
    assert bad_ext.status_code == 400

    oversized = client.post(
        "/api/scan/deepfake",
        headers=alice_headers,
        files={"file": ("huge.jpg", b"\xff\xd8\xff" + (b"\x00" * (5 * 1024 * 1024 + 100)), "image/jpeg")},
    )
    assert oversized.status_code == 413

    # --- MODULE 3: URL Scanner ---
    url_resp = client.post(
        "/api/scan/url",
        headers=alice_headers,
        json={"url": "http://192.168.1.44/paypal-secure-login-verify.xyz?account=update"},
    )
    assert url_resp.status_code == 200
    url_data = url_resp.json()
    assert url_data["module_type"] == "url"
    assert url_data["verdict"] in {"Low detected risk", "Suspicious", "High risk", "Uncertain"}
    assert url_data["metadata"]["static_analysis_only"] is True
    url_scan_id = url_data["scan_id"]

    # Invalid URL rejected
    bad_url = client.post("/api/scan/url", headers=alice_headers, json={"url": "not a url with spaces"})
    assert bad_url.status_code == 400

    # --- MODULE 4: Email Analyzer (Pasted Headers+Body AND .eml File Upload) ---
    email_raw = (
        "From: PayPal Security <alerts@paypal.com>\r\n"
        "Reply-To: support@verify-account-now.xyz\r\n"
        "Return-Path: <bounce@mailer-unknown.top>\r\n"
        "Subject: Action Required: Account Suspended\r\n"
        "Authentication-Results: mx.local; spf=fail; dkim=fail; dmarc=fail\r\n"
        "\r\n"
        "Urgent: confirm your password immediately at http://paypal-verify-login.xyz/auth"
    )
    email_resp = client.post(
        "/api/scan/email",
        headers=alice_headers,
        json={"raw_email": email_raw},
    )
    assert email_resp.status_code == 200
    email_data = email_resp.json()
    assert email_data["module_type"] == "email"
    assert email_data["metadata"]["authentication_observations"]["independently_verified"] is False
    assert email_data["metadata"]["authentication_observations"]["reported_spf"] == "fail"
    assert len(email_data["metadata"]["embedded_url_analysis"]) >= 1
    email_scan_id = email_data["scan_id"]

    # .eml upload with declared risky attachment (never executed)
    eml_bytes = (
        b"From: Billing <billing@example-invoice.top>\r\n"
        b"Subject: Overdue Invoice Attached\r\n"
        b"MIME-Version: 1.0\r\n"
        b"Content-Type: multipart/mixed; boundary=\"BOUND123\"\r\n\r\n"
        b"--BOUND123\r\n"
        b"Content-Type: text/plain\r\n\r\n"
        b"Please review the attached urgent invoice immediately.\r\n"
        b"--BOUND123\r\n"
        b"Content-Type: application/octet-stream; name=\"invoice_update.exe\"\r\n"
        b"Content-Disposition: attachment; filename=\"invoice_update.exe\"\r\n\r\n"
        b"DUMMY_BYTES_NOT_EXECUTED\r\n"
        b"--BOUND123--\r\n"
    )
    eml_resp = client.post(
        "/api/scan/email",
        headers=alice_headers,
        files={"file": ("suspicious_invoice.eml", eml_bytes, "message/rfc822")},
    )
    assert eml_resp.status_code == 200
    eml_data = eml_resp.json()
    assert eml_data["metadata"]["attachments"][0]["filename"] == "invoice_update.exe"
    assert eml_data["metadata"]["attachments"][0]["risky_extension"] is True
    eml_scan_id = eml_data["scan_id"]

    # --- SCAN HISTORY, FILTERING, SEARCH, REPORT & FILE RETRIEVAL ---
    hist_all = client.get("/api/history", headers=alice_headers).json()
    assert hist_all["count"] == 7

    hist_url = client.get("/api/history?module=url", headers=alice_headers).json()
    assert hist_url["count"] == 1
    assert hist_url["scans"][0]["scan_id"] == url_scan_id

    hist_search = client.get("/api/history?search=sample_photo", headers=alice_headers).json()
    assert hist_search["count"] == 1
    assert hist_search["scans"][0]["scan_id"] == df_scan_id

    # Reopen stored report directly from SQLite
    stored_report = client.get(f"/api/history/{df_scan_id}", headers=alice_headers)
    assert stored_report.status_code == 200
    assert stored_report.json()["file_hash"] == jpeg_sha
    assert stored_report.json()["has_file"] is True

    # Retrieve original uploaded JPEG BLOB & verify exact byte integrity
    file_resp = client.get(f"/api/history/{df_scan_id}/file", headers=alice_headers)
    assert file_resp.status_code == 200
    assert file_resp.content == jpeg_bytes

    # Retrieve original uploaded .eml BLOB
    eml_file_resp = client.get(f"/api/history/{eml_scan_id}/file?download=1", headers=alice_headers)
    assert eml_file_resp.status_code == 200
    assert eml_file_resp.content == eml_bytes

    # --- DASHBOARD STATISTICS FROM REAL SQLITE RECORDS ---
    dash = client.get("/api/dashboard", headers=alice_headers).json()
    assert dash["kpis"]["total_completed_scans"] == 7
    assert dash["by_module"]["phishing"] == 2
    assert dash["by_module"]["deepfake"] == 2
    assert dash["by_module"]["url"] == 1
    assert dash["by_module"]["email"] == 2

    # --- KNOWLEDGE GRAPH GENERATION & FILTERING ---
    graph_all = client.get("/api/graph", headers=alice_headers).json()
    assert graph_all["empty"] is False
    assert graph_all["stats"]["scan_count"] == 7
    node_ids = {n["data"]["id"] for n in graph_all["nodes"]}
    assert f"scan_{phish_scan_id}" in node_ids
    assert f"report_{phish_scan_id}" in node_ids
    assert "module_phishing" in node_ids
    edge_labels = {e["data"]["label"] for e in graph_all["edges"]}
    assert {"analyzed by", "contains", "classified as", "identified", "generated"}.issubset(edge_labels)

    # Filter Knowledge Graph by module & specific scan_id
    graph_single = client.get(f"/api/graph?scan_id={url_scan_id}", headers=alice_headers).json()
    assert graph_single["stats"]["scan_count"] == 1
    single_ids = {n["data"]["id"] for n in graph_single["nodes"]}
    assert f"scan_{url_scan_id}" in single_ids
    assert f"scan_{phish_scan_id}" not in single_ids

    # --- UNAUTHORIZED RECORD ACCESS (BOB CANNOT ACCESS ALICE'S DATA) ---
    assert client.get(f"/api/history/{df_scan_id}", headers=bob_headers).status_code == 404
    assert client.get(f"/api/history/{df_scan_id}/file", headers=bob_headers).status_code == 404
    assert client.delete(f"/api/history/{df_scan_id}", headers=bob_headers).status_code == 404
    assert client.get("/api/dashboard", headers=bob_headers).json()["kpis"]["total_completed_scans"] == 0
    assert client.get("/api/graph", headers=bob_headers).json()["empty"] is True

    # --- PERSISTENCE ACROSS RE-INIT / SERVER RESTART ---
    database.init_db(isolated_db_path)  # Must never wipe existing records
    after_reinit = client.get(f"/api/history/{email_scan_id}", headers=alice_headers)
    assert after_reinit.status_code == 200

    # --- SQLITE BACKUP & RESTORE ---
    backup_dir = isolated_db_path.parent / "test_backups"
    bkp_path = backup.create_backup(source_db=isolated_db_path, backup_dir=backup_dir)
    assert bkp_path.exists()
    bkp_conn = sqlite3.connect(str(bkp_path))
    bkp_count = bkp_conn.execute("SELECT COUNT(*) FROM scan_history").fetchone()[0]
    bkp_conn.close()
    assert bkp_count == 7

    # --- RECORD DELETION + CASCADE ---
    del_resp = client.delete(f"/api/history/{df_scan_id}", headers=alice_headers)
    assert del_resp.status_code == 200
    assert client.get(f"/api/history/{df_scan_id}", headers=alice_headers).status_code == 404
    assert client.get(f"/api/history/{df_scan_id}/file", headers=alice_headers).status_code == 404

    # Restore backup to a separate test DB file and confirm deleted scan existed in backup
    restored_db = isolated_db_path.parent / "restored.db"
    backup.restore_backup(bkp_path, target_db=restored_db)
    r_conn = sqlite3.connect(str(restored_db))
    restored_count = r_conn.execute("SELECT COUNT(*) FROM scan_history").fetchone()[0]
    r_conn.close()
    assert restored_count == 7


def test_offline_model_status_and_metrics(client: TestClient) -> None:
    st = client.get("/api/models/status")
    assert st.status_code == 200
    data = st.json()
    assert data["all_ready"] is True
    for mod in ("phishing", "deepfake", "url", "email"):
        assert data["modules"][mod]["ready"] is True

    # Non-existent scan returns 404 cleanly
    auth_rate_limiter.reset()
    token = client.post(
        "/api/auth/login",
        json={"email": "alice@test.local", "password": "SecurePassword123"},
    ).json()["token"]
    not_found = client.get("/api/history/999999", headers=_auth_header(token))
    assert not_found.status_code == 404


def test_profile_student_trial_plans_activity_and_settings(client: TestClient) -> None:
    auth_rate_limiter.reset()

    # Verify new local editorial assets & fonts serve offline with HTTP 200
    for asset_path in (
        "/assets/icons/cybersentinel-logo.jpg",
        "/assets/fonts/cormorant-garamond-latin-400.woff2",
        "/assets/fonts/inter-latin-400.woff2",
        "/js/sidebar.js",
        "/js/profile.js",
    ):
        assert client.get(asset_path).status_code == 200

    # Login as Alice
    token = client.post(
        "/api/auth/login",
        json={"email": "alice@test.local", "password": "SecurePassword123"},
    ).json()["token"]
    headers = _auth_header(token)

    # 1. Profile update (Individual -> Student with education details)
    upd = client.put(
        "/api/profile",
        headers=headers,
        json={
            "name": "Alice Updated",
            "phone": "+91-9876543210",
            "bio": "Final-year cybersecurity student.",
            "account_type": "Student",
            "university_name": "Brainware University",
            "course_degree": "BCA",
            "university_email": "alice@brainwareuniversity.ac.in",
            "graduation_year": "2026",
        },
    )
    assert upd.status_code == 200
    prof = upd.json()["profile"]
    assert prof["name"] == "Alice Updated"
    assert prof["phone"] == "+91-9876543210"
    assert prof["account_type"] == "Student"
    # MUST NOT auto-verify merely because of educational domain
    assert prof["student_verification_status"] == "submitted_pending_review"
    assert prof["subscription_plan"] == "Free"

    # 2. Profile photograph upload, invalid signature rejection, retrieval, deletion
    bad_avatar = client.post(
        "/api/profile/photo",
        headers=headers,
        files={"file": ("bad.jpg", b"not-a-real-image", "image/jpeg")},
    )
    assert bad_avatar.status_code == 400

    png_bytes = _make_png_bytes()
    ok_avatar = client.post(
        "/api/profile/photo",
        headers=headers,
        files={"file": ("avatar.png", png_bytes, "image/png")},
    )
    assert ok_avatar.status_code == 200
    assert ok_avatar.json()["profile"]["has_profile_photo"] is True

    get_avatar = client.get("/api/profile/photo", headers=headers)
    assert get_avatar.status_code == 200
    assert get_avatar.content == png_bytes

    del_avatar = client.delete("/api/profile/photo", headers=headers)
    assert del_avatar.status_code == 200
    assert del_avatar.json()["profile"]["has_profile_photo"] is False
    assert client.get("/api/profile/photo", headers=headers).status_code == 404

    # 3. Transparent 2-step local demo Student Pro trial
    sub_trial = client.post(
        "/api/profile/student-trial",
        headers=headers,
        json={"action": "submit", "university_email": "alice@brainwareuniversity.ac.in"},
    )
    assert sub_trial.status_code == 200
    assert sub_trial.json()["status"] == "submitted_pending_review"

    confirm_trial = client.post(
        "/api/profile/student-trial",
        headers=headers,
        json={"action": "confirm_demo"},
    )
    assert confirm_trial.status_code == 200
    trial_prof = confirm_trial.json()["profile"]
    assert trial_prof["student_verification_status"] == "demo_verified"
    assert trial_prof["subscription_plan"] == "Pro"
    assert trial_prof["trial_start_date"] is not None
    assert trial_prof["trial_expiration_date"] is not None

    # 4. Subscription demonstration plan switching
    switch_biz = client.post("/api/subscription/plan", headers=headers, json={"plan": "Business"})
    assert switch_biz.status_code == 200
    assert switch_biz.json()["profile"]["subscription_plan"] == "Business"

    # 5. Recent Activity grouped by date with privacy-safe titles
    act = client.get("/api/activity/recent", headers=headers)
    assert act.status_code == 200
    act_data = act.json()
    assert act_data["total"] >= 1
    assert any(g["label"] == "Today" for g in act_data["groups"])
    first_item = act_data["groups"][0]["items"][0]
    assert "http://" not in first_item["title"]

    # 6. Date-range filtering on Scan History
    today_iso = database.utc_now_iso()[:10]
    hist_today = client.get(
        f"/api/history?date_from={today_iso}&date_to={today_iso}", headers=headers
    )
    assert hist_today.status_code == 200
    assert hist_today.json()["count"] >= 1

    hist_future = client.get("/api/history?date_from=2099-01-01", headers=headers)
    assert hist_future.status_code == 200
    assert hist_future.json()["count"] == 0

    # 7. Secure Password Change
    wrong_pw = client.post(
        "/api/profile/password",
        headers=headers,
        json={"current_password": "WrongPassword9", "new_password": "NewPassword456"},
    )
    assert wrong_pw.status_code == 401

    good_pw = client.post(
        "/api/profile/password",
        headers=headers,
        json={"current_password": "SecurePassword123", "new_password": "NewPassword456"},
    )
    assert good_pw.status_code == 200

    relogin = client.post(
        "/api/auth/login",
        json={"email": "alice@test.local", "password": "NewPassword456"},
    )
    assert relogin.status_code == 200

    # 8. Clear all user scan history
    cleared = client.delete("/api/history", headers=headers)
    assert cleared.status_code == 200
    assert cleared.json()["deleted_count"] >= 1
    assert client.get("/api/history", headers=headers).json()["count"] == 0


def test_railway_production_readiness_and_four_graphs(client: TestClient) -> None:
    auth_rate_limiter.reset()

    # 1. Health aliases & security headers
    h1 = client.get("/api/health")
    h2 = client.get("/health")
    assert h1.status_code == 200 and h2.status_code == 200
    assert h1.json()["status"] == "ok"
    assert h1.headers.get("x-content-type-options") == "nosniff"
    assert h1.headers.get("x-frame-options") == "DENY"
    assert h1.headers.get("permissions-policy") is not None

    # 2. Automatic evaluated_metrics.json seeding on fresh SQLite volume DB
    metrics_resp = client.get("/api/models/metrics")
    assert metrics_resp.status_code == 200
    metrics_list = metrics_resp.json()["metrics"]
    assert len(metrics_list) == 4
    by_mod = {m["module_type"]: m for m in metrics_list}
    for mod in ("phishing", "deepfake", "url", "email"):
        assert mod in by_mod
        assert by_mod[mod]["accuracy"] >= 0.88

    # 3. Model status reports all four modules + spam classifier ready
    st = client.get("/api/models/status").json()
    assert st["all_ready"] is True
    assert st["modules"]["email"]["spam_classifier_ready"] is True

    # 4. Run 1 scan per module and verify ALL FOUR independent Knowledge Graphs
    reg = client.post(
        "/api/auth/register",
        json={"name": "Cloud Tester", "email": "cloud@test.local", "password": "CloudPassword123"},
    )
    assert reg.status_code == 201
    headers = _auth_header(reg.json()["token"])

    assert client.post("/api/scan/phishing", headers=headers, json={"text": "Urgent: verify your password now at http://evil.xyz"}).status_code == 200
    assert client.post("/api/scan/deepfake", headers=headers, files={"file": ("t.png", _make_png_bytes(), "image/png")}).status_code == 200
    assert client.post("/api/scan/url", headers=headers, json={"url": "https://www.google.com"}).status_code == 200
    assert client.post("/api/scan/email", headers=headers, json={"headers": "From: a@b.com\nSubject: Hi", "body": "Hello team, meeting at 3pm."}).status_code == 200

    for mod in ("phishing", "deepfake", "url", "email"):
        g = client.get(f"/api/graph/{mod}", headers=headers)
        assert g.status_code == 200
        gdata = g.json()
        assert gdata["empty"] is False
        assert gdata["stats"]["scan_count"] == 1
        node_ids = {n["data"]["id"] for n in gdata["nodes"]}
        assert f"module_{mod}" in node_ids
        # Ensure strict independence: no other module node leaks into this module's graph
        for other in ("phishing", "deepfake", "url", "email"):
            if other != mod:
                assert f"module_{other}" not in node_ids

    assert client.get("/api/graph/invalid_module", headers=headers).status_code == 400


