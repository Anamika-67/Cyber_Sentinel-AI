"""
Module Four: Email Analyzer.

Parses pasted email content/headers or uploaded .eml files using Python's
built-in `email` package. Reuses the Phishing Detection ML model and static
URL Scanner without executing attachments, rendering active HTML, or fetching
remote resources.

Clearly distinguishes *reported* SPF/DKIM/DMARC header values from independently
verified cryptographic or DNS authentication results.
"""

from __future__ import annotations

from collections import Counter
import email
import email.policy
import re
import threading
import time
from email.utils import parseaddr
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Optional

import joblib
import numpy as np
from scipy import sparse

from backend.config import MODELS_DIR
from backend.detectors.common import (
    clamp_risk_score,
    classify_risk_level,
    extract_text_indicators,
    extract_urls_from_text,
    normalize_text,
)
from backend.detectors.phishing import analyze_phishing_text
from backend.detectors.url_scanner import BRAND_KEYWORDS, analyze_url

EMAIL_SPAM_MODEL_PATH: Path = MODELS_DIR / "email_spam_model.joblib"
_spam_lock = threading.Lock()
_cached_spam_artifact: Optional[dict[str, Any]] = None
_cached_vocab_index: Optional[dict[str, int]] = None


def load_email_spam_model(force_reload: bool = False) -> Optional[dict[str, Any]]:
    """Load the serialized 3,000-word BoW Email Spam classifier once and reuse it."""
    global _cached_spam_artifact, _cached_vocab_index
    with _spam_lock:
        if _cached_spam_artifact is not None and not force_reload:
            return _cached_spam_artifact
        if not EMAIL_SPAM_MODEL_PATH.exists():
            return None
        artifact = joblib.load(EMAIL_SPAM_MODEL_PATH)
        vocab = artifact.get("vocabulary") or []
        _cached_vocab_index = {w.lower(): idx for idx, w in enumerate(vocab)}
        _cached_spam_artifact = artifact
        return _cached_spam_artifact


def predict_email_spam_score(text: str) -> tuple[Optional[float], int]:
    """
    Vectorize raw email text into the exact trained Bag-of-Words vocabulary from
    `emails.csv` and return (spam_probability, matched_token_count).
    """
    artifact = load_email_spam_model()
    if artifact is None or not _cached_vocab_index:
        return None, 0
    tokens = re.findall(r"[a-z]+", (text or "").lower())
    if not tokens:
        return None, 0
    counts = Counter(tokens)
    cols: list[int] = []
    vals: list[float] = []
    matched_total = 0
    for tok, cnt in counts.items():
        idx = _cached_vocab_index.get(tok)
        if idx is not None:
            cols.append(idx)
            vals.append(float(cnt))
            matched_total += cnt
    if matched_total < 3:
        return None, matched_total
    vec = sparse.csr_matrix(
        (vals, ([0] * len(cols), cols)),
        shape=(1, len(_cached_vocab_index)),
        dtype=np.float32,
    )
    proba = float(artifact["pipeline"].predict_proba(vec)[0, 1])
    return round(proba, 4), matched_total

RISKY_ATTACHMENT_EXTENSIONS = {
    ".exe",
    ".scr",
    ".bat",
    ".cmd",
    ".com",
    ".pif",
    ".js",
    ".jse",
    ".vbs",
    ".vbe",
    ".wsf",
    ".hta",
    ".msi",
    ".ps1",
    ".iso",
    ".img",
    ".lnk",
    ".docm",
    ".xlsm",
    ".pptm",
    ".jar",
    ".apk",
    ".dll",
}

ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z", ".gz", ".tar"}


class _SafeHTMLTextExtractor(HTMLParser):
    """Safely extract visible text and href links from HTML without executing or rendering it."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.text_parts: list[str] = []
        self.href_urls: list[str] = []
        self._skip_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        low = tag.lower()
        if low in {"script", "style"}:
            self._skip_depth += 1
        for k, v in attrs:
            if k.lower() == "href" and v and re.match(r"^https?://", v.strip(), re.IGNORECASE):
                self.href_urls.append(v.strip())

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in {"script", "style"} and self._skip_depth > 0:
            self._skip_depth -= 1

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0 and data.strip():
            self.text_parts.append(data.strip())


def _extract_domain(addr: str) -> str:
    if not addr or "@" not in addr:
        return ""
    return addr.rsplit("@", 1)[-1].strip().lower().strip(">")


def _parse_reported_auth_results(auth_headers: list[str], received_spf_headers: list[str]) -> dict[str, Any]:
    """
    Extract *reported* SPF, DKIM, and DMARC status strings from email headers.
    Explicitly marks these as reported header observations, not live DNS/crypto verification.
    """
    combined_auth = " ; ".join(auth_headers).lower()
    combined_spf = " ; ".join(received_spf_headers).lower()

    def _find_result(mechanism: str, text: str) -> str:
        m = re.search(rf"\b{mechanism}\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror|bestguesspass)", text)
        return m.group(1) if m else "unavailable"

    spf = _find_result("spf", combined_auth)
    if spf == "unavailable" and combined_spf:
        m_spf = re.match(r"\s*(pass|fail|softfail|neutral|none|temperror|permerror)", combined_spf)
        if m_spf:
            spf = m_spf.group(1)
    dkim = _find_result("dkim", combined_auth)
    dmarc = _find_result("dmarc", combined_auth)

    return {
        "reported_spf": spf,
        "reported_dkim": dkim,
        "reported_dmarc": dmarc,
        "independently_verified": False,
        "verification_note": (
            "These SPF, DKIM, and DMARC values are reported by upstream mail headers only. "
            "CyberSentinel AI operates offline and does not perform live DNS or cryptographic verification."
        ),
    }


def parse_email_input(
    *,
    raw_email: Optional[str] = None,
    headers_text: Optional[str] = None,
    body_text: Optional[str] = None,
    eml_bytes: Optional[bytes] = None,
) -> dict[str, Any]:
    """Parse raw .eml bytes or pasted email headers/body into structured components."""
    if eml_bytes is not None:
        msg = email.message_from_bytes(eml_bytes, policy=email.policy.default)
    else:
        combined = (raw_email or "").strip()
        if not combined:
            h = (headers_text or "").strip()
            b = (body_text or "").strip()
            combined = f"{h}\n\n{b}".strip() if h else b
        if not combined:
            raise ValueError("Please provide email content, headers, or upload a .eml file.")

        # If input does not appear to start with RFC822 headers, treat as body-only
        first_line = combined.splitlines()[0] if combined.splitlines() else ""
        has_header_syntax = bool(re.match(r"^[A-Za-z][A-Za-z0-9-]*:\s*", first_line))
        if has_header_syntax:
            msg = email.message_from_string(combined, policy=email.policy.default)
        else:
            msg = email.message_from_string("\n" + combined, policy=email.policy.default)

    from_raw = str(msg.get("From", "") or "")
    reply_to_raw = str(msg.get("Reply-To", "") or "")
    return_path_raw = str(msg.get("Return-Path", "") or "")
    subject = str(msg.get("Subject", "") or "")
    date_header = str(msg.get("Date", "") or "")

    from_name, from_addr = parseaddr(from_raw)
    reply_name, reply_addr = parseaddr(reply_to_raw)
    _, return_addr = parseaddr(return_path_raw)

    from_domain = _extract_domain(from_addr)
    reply_domain = _extract_domain(reply_addr)
    return_domain = _extract_domain(return_addr)

    auth_headers = [str(v) for v in (msg.get_all("Authentication-Results") or [])]
    received_spf = [str(v) for v in (msg.get_all("Received-SPF") or [])]
    auth_info = _parse_reported_auth_results(auth_headers, received_spf)

    plain_parts: list[str] = []
    html_urls: list[str] = []
    attachments: list[dict[str, Any]] = []

    if msg.is_multipart():
        for part in msg.walk():
            disposition = str(part.get_content_disposition() or "").lower()
            filename = part.get_filename()
            content_type = part.get_content_type()

            if filename or disposition == "attachment":
                payload_bytes = part.get_payload(decode=True) or b""
                ext = "." + filename.rsplit(".", 1)[-1].lower() if filename and "." in filename else ""
                attachments.append(
                    {
                        "filename": filename or "unnamed_attachment",
                        "declared_content_type": content_type,
                        "size_bytes": len(payload_bytes),
                        "risky_extension": ext in RISKY_ATTACHMENT_EXTENSIONS,
                        "archive_extension": ext in ARCHIVE_EXTENSIONS,
                    }
                )
                continue

            if content_type == "text/plain":
                try:
                    content = part.get_content()
                except Exception:
                    raw_b = part.get_payload(decode=True) or b""
                    content = raw_b.decode("utf-8", errors="replace")
                if isinstance(content, str) and content.strip():
                    plain_parts.append(content)
            elif content_type == "text/html":
                try:
                    html_str = part.get_content()
                except Exception:
                    raw_b = part.get_payload(decode=True) or b""
                    html_str = raw_b.decode("utf-8", errors="replace")
                if isinstance(html_str, str) and html_str.strip():
                    parser = _SafeHTMLTextExtractor()
                    parser.feed(html_str)
                    html_urls.extend(parser.href_urls)
                    if not plain_parts and parser.text_parts:
                        plain_parts.append(" ".join(parser.text_parts))
    else:
        content_type = msg.get_content_type()
        try:
            body_val = msg.get_content()
        except Exception:
            raw_b = msg.get_payload(decode=True) or b""
            body_val = raw_b.decode("utf-8", errors="replace")
        if isinstance(body_val, bytes):
            body_val = body_val.decode("utf-8", errors="replace")
        if content_type == "text/html":
            parser = _SafeHTMLTextExtractor()
            parser.feed(body_val)
            html_urls.extend(parser.href_urls)
            plain_parts.append(" ".join(parser.text_parts))
        else:
            plain_parts.append(str(body_val or ""))

    extracted_body = normalize_text("\n".join(plain_parts))
    text_urls = extract_urls_from_text(f"{subject}\n{extracted_body}")

    # Deduplicate all embedded URLs
    all_urls: list[str] = []
    seen_urls: set[str] = set()
    for u in text_urls + html_urls:
        if u not in seen_urls:
            seen_urls.add(u)
            all_urls.append(u)

    return {
        "sender": {
            "from_raw": from_raw or "Unavailable",
            "from_display_name": from_name or "Unavailable",
            "from_address": from_addr or "Unavailable",
            "from_domain": from_domain or "Unavailable",
            "reply_to_address": reply_addr or "Unavailable",
            "reply_to_domain": reply_domain or "Unavailable",
            "return_path_address": return_addr or "Unavailable",
            "return_path_domain": return_domain or "Unavailable",
            "subject": subject or "Unavailable",
            "date": date_header or "Unavailable",
        },
        "authentication": auth_info,
        "attachments": attachments,
        "body_text": extracted_body,
        "subject": subject,
        "embedded_urls": all_urls[:10],
    }


def analyze_email(
    *,
    raw_email: Optional[str] = None,
    headers_text: Optional[str] = None,
    body_text: Optional[str] = None,
    eml_bytes: Optional[bytes] = None,
) -> dict[str, Any]:
    """
    Perform complete defensive email threat analysis by combining:
    - RFC822 header & sender domain consistency analysis
    - Reported SPF/DKIM/DMARC header observations
    - Attachment filename & declared type inspection
    - Reused Phishing Detection ML classifier on subject + body
    - Reused static URL Scanner on embedded URLs
    """
    start = time.perf_counter()
    parsed = parse_email_input(
        raw_email=raw_email,
        headers_text=headers_text,
        body_text=body_text,
        eml_bytes=eml_bytes,
    )

    sender = parsed["sender"]
    auth = parsed["authentication"]
    attachments = parsed["attachments"]
    embedded_urls = parsed["embedded_urls"]

    subject_clean = parsed["subject"].strip()
    body_clean = parsed["body_text"].strip()
    combined_content = normalize_text(f"{subject_clean}\n{body_clean}")

    # 1. Reuse Phishing Detection ML model + dedicated Email Spam BoW classifier on email content
    email_spam_score: Optional[float] = None
    spam_vocab_hits = 0
    if combined_content:
        phish_res = analyze_phishing_text(
            combined_content,
            sender="" if sender["from_address"] == "Unavailable" else sender["from_address"],
        )
        phish_model_score = float(phish_res["model_score"])
        phish_model_name = phish_res["model_name"]
        phish_model_version = phish_res["model_version"]
        email_spam_score, spam_vocab_hits = predict_email_spam_score(combined_content)
    else:
        phish_res = None
        phish_model_score = 0.5
        phish_model_name = "Header-Only Fallback"
        phish_model_version = "1.0.0"

    # Blend phishing and dedicated email-spam probabilities cleanly
    if email_spam_score is not None:
        content_ml_score = 0.65 * phish_model_score + 0.35 * email_spam_score
    else:
        content_ml_score = phish_model_score

    # 2. Reuse static URL Scanner on embedded URLs (up to 8 unique links)
    url_analyses: list[dict[str, Any]] = []
    max_url_score = 0.0
    for url_str in embedded_urls[:8]:
        try:
            u_res = analyze_url(url_str)
            url_analyses.append(
                {
                    "url": url_str,
                    "verdict": u_res["verdict"],
                    "risk_level": u_res["risk_level"],
                    "risk_score": u_res["risk_score"],
                    "model_score": u_res["model_score"],
                    "indicators": u_res["detected_indicators"][:4],
                }
            )
            if u_res["model_score"] > max_url_score:
                max_url_score = float(u_res["model_score"])
        except Exception:
            # Malformed URL in email body; note safely without failing entire scan
            url_analyses.append(
                {
                    "url": url_str,
                    "verdict": "Uncertain",
                    "risk_level": "Uncertain",
                    "risk_score": None,
                    "model_score": None,
                    "indicators": ["Malformed or non-standard URL syntax"],
                }
            )

    # 3. Header, authentication, domain consistency, and attachment indicators
    indicators: list[str] = []
    header_risk_points = 0

    from_dom = sender["from_domain"]
    reply_dom = sender["reply_to_domain"]
    ret_dom = sender["return_path_domain"]

    reply_mismatch = (
        from_dom != "Unavailable"
        and reply_dom != "Unavailable"
        and from_dom != reply_dom
    )
    if reply_mismatch:
        indicators.append(f"Reply-To domain ({reply_dom}) differs from From domain ({from_dom})")
        header_risk_points += 14

    return_mismatch = (
        from_dom != "Unavailable"
        and ret_dom != "Unavailable"
        and from_dom != ret_dom
        and not ret_dom.endswith("." + from_dom)
    )
    if return_mismatch:
        indicators.append(f"Return-Path domain ({ret_dom}) differs from From domain ({from_dom})")
        header_risk_points += 10

    # Display name brand impersonation check
    disp_low = (sender["from_display_name"] or "").lower()
    if disp_low != "unavailable" and from_dom != "Unavailable":
        for brand in BRAND_KEYWORDS:
            if brand in disp_low and brand not in from_dom:
                indicators.append(
                    f"Display name references '{brand}' while sender domain is '{from_dom}'"
                )
                header_risk_points += 14
                break

    # Reported SPF / DKIM / DMARC checks
    if auth["reported_spf"] in {"fail", "softfail"}:
        indicators.append(f"Reported SPF header indicates {auth['reported_spf']} (unverified header)")
        header_risk_points += 12
    if auth["reported_dkim"] == "fail":
        indicators.append("Reported DKIM header indicates fail (unverified header)")
        header_risk_points += 12
    if auth["reported_dmarc"] == "fail":
        indicators.append("Reported DMARC header indicates fail (unverified header)")
        header_risk_points += 14

    # Attachments check
    risky_attachments = [a for a in attachments if a["risky_extension"]]
    archive_attachments = [a for a in attachments if a["archive_extension"]]
    if risky_attachments:
        names = ", ".join(a["filename"] for a in risky_attachments[:3])
        indicators.append(f"High-risk executable/script attachment type detected ({names})")
        header_risk_points += 18
    elif archive_attachments:
        names = ", ".join(a["filename"] for a in archive_attachments[:3])
        indicators.append(f"Compressed archive attachment present ({names})")
        header_risk_points += 6

    # Content indicators from common helper
    content_ind = extract_text_indicators(
        combined_content,
        "" if sender["from_address"] == "Unavailable" else sender["from_address"],
    )
    for item in content_ind["indicators"]:
        if item not in indicators:
            indicators.append(item)

    if any(u.get("risk_level") == "High risk" for u in url_analyses):
        indicators.append("One or more embedded URLs classified as high risk")
        header_risk_points += 10
    elif any(u.get("risk_level") == "Suspicious" for u in url_analyses):
        indicators.append("One or more embedded URLs classified as suspicious")
        header_risk_points += 5

    if email_spam_score is not None and email_spam_score >= 0.65:
        indicators.append(
            f"Email spam classifier detected strong spam vocabulary patterns (score: {email_spam_score:.2f})"
        )

    # Combined ML model score (kept separate from heuristic risk score)
    if url_analyses and any(u["model_score"] is not None for u in url_analyses):
        combined_model_score = round(
            min(1.0, 0.72 * content_ml_score + 0.28 * max_url_score), 4
        )
    else:
        combined_model_score = round(content_ml_score, 4)

    header_risk_points = min(35, header_risk_points)

    # Combine ML model score and header/attachment risk cleanly
    if combined_model_score < 0.25 and header_risk_points == 0:
        risk_score = clamp_risk_score(combined_model_score * 100.0)
    else:
        risk_score = clamp_risk_score(combined_model_score * 75.0 + header_risk_points)

    # Uncertain check if no body AND no meaningful headers
    has_any_header = any(
        sender[k] != "Unavailable"
        for k in ("from_address", "subject", "reply_to_address", "return_path_address")
    )
    is_uncertain = (not combined_content and not has_any_header) or (
        len(combined_content.split()) < 3 and header_risk_points == 0 and 0.40 <= combined_model_score <= 0.60
    )

    risk_level = classify_risk_level(risk_score, is_uncertain=is_uncertain)

    if is_uncertain:
        verdict = "Uncertain"
        explanation = (
            "Insufficient email headers or message content were provided for reliable classification. "
            "Paste the full email headers and body or upload a complete .eml file."
        )
    elif risk_level == "High risk":
        verdict = "High-Risk Phishing / Malicious Email"
        explanation = (
            f"The email analysis produced a high risk score ({risk_score}/100; combined ML score "
            f"{combined_model_score:.2f}) due to phishing content patterns and/or suspicious header, "
            "link, or attachment indicators. Do not open attachments or click links."
        )
    elif risk_level == "Suspicious":
        verdict = "Suspicious Email"
        explanation = (
            f"The email shows moderate threat indicators (risk score {risk_score}/100; combined ML score "
            f"{combined_model_score:.2f}). Independently verify the sender before replying or following links."
        )
    else:
        verdict = "Low Detected Risk"
        explanation = (
            f"The email content and header inspection produced a low risk score ({risk_score}/100; "
            f"combined ML score {combined_model_score:.2f}). Note: low detected risk does not guarantee safety."
        )

    if not indicators:
        indicators.append("No strong email spoofing, authentication failure, or phishing indicators detected")

    duration = round(time.perf_counter() - start, 4)

    extracted_features = {
        "has_subject": bool(subject_clean),
        "body_word_count": len(body_clean.split()),
        "embedded_url_count": len(embedded_urls),
        "attachment_count": len(attachments),
        "risky_attachment_count": len(risky_attachments),
        "reply_to_mismatch": reply_mismatch,
        "return_path_mismatch": return_mismatch,
        "phishing_model_score": round(phish_model_score, 4),
        "email_spam_model_score": email_spam_score,
        "email_spam_vocab_hits": spam_vocab_hits,
        "max_url_model_score": round(max_url_score, 4),
        "header_risk_adjustment": header_risk_points,
    }

    spam_artifact = load_email_spam_model()
    model_label = (
        f"Email Pipeline ({phish_model_name} + {spam_artifact['model_name']} + URL Scanner)"
        if spam_artifact is not None
        else f"Email Pipeline ({phish_model_name} + URL Scanner)"
    )
    resolved_version = spam_artifact.get("model_version", phish_model_version) if spam_artifact else phish_model_version

    return {
        "module_type": "email",
        "verdict": verdict,
        "risk_score": risk_score,
        "model_score": combined_model_score,
        "risk_level": risk_level,
        "detected_indicators": indicators,
        "extracted_features": extracted_features,
        "metadata": {
            "sender_info": sender,
            "authentication_observations": auth,
            "attachments": attachments,
            "embedded_url_analysis": url_analyses,
        },
        "explanation": explanation,
        "scoring_policy": (
            "Combined model score blends the Phishing ML classifier (65%) and dedicated Email Spam BoW "
            "classifier (35%) for email content, weighted 72%/28% with the maximum static URL ML score "
            "when links are present. Risk score (0-100) combines the scaled ML score with bounded header, "
            "authentication, and attachment signals (up to +35 points). Reported SPF/DKIM/DMARC values "
            "are header observations only."
        ),
        "model_name": model_label,
        "model_version": resolved_version,
        "analysis_duration": duration,
    }
