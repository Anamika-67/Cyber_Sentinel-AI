"""
Shared detection policy helpers and reusable text/URL indicator extractors.

Detection Policy (Application-Level Risk Thresholds):
- 0  to 34  : Low detected risk
- 35 to 64  : Suspicious
- 65 to 100 : High risk
- Insufficient or ambiguous evidence: Uncertain

Model prediction probabilities (model_score in [0.0, 1.0]) are always stored
and reported separately from application-level risk_score (0..100).
"""

from __future__ import annotations

import re
from typing import Any

from backend.config import RISK_LOW_MAX, RISK_SUSPICIOUS_MAX

URL_REGEX = re.compile(
    r"(?:https?://|www\.)[^\s<>\"'()]+",
    re.IGNORECASE,
)

URGENCY_PATTERNS = [
    r"\burgent\b",
    r"\bimmediately\b",
    r"\bact now\b",
    r"\bwithin 24 hours\b",
    r"\bwithin 48 hours\b",
    r"\bfinal notice\b",
    r"\bfinal warning\b",
    r"\baccount (?:will be |has been )?(?:suspended|locked|closed|terminated|restricted|limited)\b",
    r"\baction required\b",
    r"\bexpires? (?:today|soon|in \d+)\b",
    r"\bverify (?:now|immediately|your account)\b",
]

CREDENTIAL_PATTERNS = [
    r"\bpassword\b",
    r"\bpasscode\b",
    r"\botp\b",
    r"\bone[- ]time (?:password|code)\b",
    r"\bverification code\b",
    r"\bpin\b",
    r"\bcredit card\b",
    r"\bdebit card\b",
    r"\bcvv\b",
    r"\bsocial security\b",
    r"\bssn\b",
    r"\bbank account\b",
    r"\bconfirm your (?:identity|credentials|details|account|login)\b",
    r"\blogin (?:details|credentials|information)\b",
    r"\bupdate (?:your )?(?:billing|payment|account) (?:details|information)\b",
]

SUSPICIOUS_KEYWORDS = [
    "verify",
    "suspended",
    "unauthorized",
    "unusual activity",
    "security alert",
    "click here",
    "click the link",
    "claim your prize",
    "you have won",
    "lottery",
    "wire transfer",
    "gift card",
    "invoice attached",
    "overdue payment",
    "tax refund",
    "confirm now",
    "reactivate",
    "restore access",
    "unlock account",
]

SUSPICIOUS_TLDS = {
    ".xyz",
    ".top",
    ".tk",
    ".ml",
    ".ga",
    ".cf",
    ".gq",
    ".buzz",
    ".click",
    ".work",
    ".pw",
    ".cc",
    ".zip",
    ".mov",
    ".club",
    ".online",
    ".site",
    ".icu",
    ".rest",
    ".fit",
}


def clamp_risk_score(score: float) -> int:
    """Clamp numeric risk score to the integer range [0, 100]."""
    return max(0, min(100, int(round(score))))


def classify_risk_level(risk_score: int, is_uncertain: bool = False) -> str:
    """Map an integer risk score (0..100) to the standard application risk level."""
    if is_uncertain:
        return "Uncertain"
    if risk_score <= RISK_LOW_MAX:
        return "Low detected risk"
    if risk_score <= RISK_SUSPICIOUS_MAX:
        return "Suspicious"
    return "High risk"


def normalize_text(text: str) -> str:
    """Clean control characters and collapse excessive whitespace without stripping URLs."""
    cleaned = text.replace("\x00", " ").replace("\r\n", "\n").replace("\r", "\n")
    return re.sub(r"[ \t]+", " ", cleaned).strip()


def extract_urls_from_text(text: str, max_urls: int = 20) -> list[str]:
    """Extract unique HTTP/HTTPS/www URLs from text without visiting them."""
    found = URL_REGEX.findall(text or "")
    unique: list[str] = []
    seen: set[str] = set()
    for raw in found:
        url = raw.rstrip(".,;:!?)\"'")
        if url.lower().startswith("www."):
            url = "http://" + url
        if url not in seen:
            seen.add(url)
            unique.append(url)
        if len(unique) >= max_urls:
            break
    return unique


def extract_text_indicators(text: str, sender: str = "") -> dict[str, Any]:
    """
    Extract supporting phishing indicators from message text and optional sender.
    Returns structured findings and human-readable indicator strings.
    """
    low = (text or "").lower()
    urls = extract_urls_from_text(text or "")

    urgency_matches: list[str] = []
    for pat in URGENCY_PATTERNS:
        m = re.search(pat, low)
        if m:
            urgency_matches.append(m.group(0))

    credential_matches: list[str] = []
    for pat in CREDENTIAL_PATTERNS:
        m = re.search(pat, low)
        if m:
            credential_matches.append(m.group(0))

    keyword_matches = [kw for kw in SUSPICIOUS_KEYWORDS if kw in low]

    indicators: list[str] = []
    if urgency_matches:
        indicators.append("Urgency or pressure language detected")
    if credential_matches:
        indicators.append("Credential or sensitive information request detected")
    if len(keyword_matches) >= 2:
        indicators.append("Multiple suspicious phishing keywords present")
    elif len(keyword_matches) == 1:
        indicators.append(f"Suspicious keyword detected ({keyword_matches[0]})")

    if urls:
        indicators.append("Embedded URL(s) present in message")
        if any(u.lower().startswith("http://") for u in urls):
            indicators.append("Unencrypted HTTP link embedded in message")
        if any(re.search(r"https?://\d{1,3}(?:\.\d{1,3}){3}", u) for u in urls):
            indicators.append("IP-address-based URL embedded in message")
        if any(any(tld in u.lower() for tld in SUSPICIOUS_TLDS) for u in urls):
            indicators.append("Embedded link uses a commonly abused top-level domain")

    sender_clean = (sender or "").strip().lower()
    sender_suspicious = False
    if sender_clean:
        if any(sender_clean.endswith(tld) or (tld + "/") in sender_clean for tld in SUSPICIOUS_TLDS):
            sender_suspicious = True
            indicators.append("Sender domain uses a commonly abused top-level domain")
        if re.search(r"(paypa1|micr0soft|g00gle|amaz0n|app1e|bank-verify|secure-login)", sender_clean):
            sender_suspicious = True
            indicators.append("Sender address contains potential brand-impersonation pattern")

    return {
        "urgency_matches": urgency_matches[:6],
        "credential_matches": credential_matches[:6],
        "keyword_matches": keyword_matches[:8],
        "embedded_urls": urls,
        "sender_suspicious": sender_suspicious,
        "indicators": indicators,
    }
