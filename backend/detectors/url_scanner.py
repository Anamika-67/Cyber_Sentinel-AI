"""
Module Three: Defensive URL Scanner.

Performs purely static lexical and structural feature extraction paired with a
trained Scikit-learn classifier serialized with Joblib.

Safety guarantees:
- NEVER opens, visits, crawls, resolves DNS, or downloads content from submitted URLs.
- NEVER treats HTTPS as proof that a website is safe.
"""

from __future__ import annotations

import ipaddress
import math
import re
import threading
import time
from collections import Counter
from pathlib import Path
from typing import Any, Iterable, Optional
from urllib.parse import parse_qs, urlparse

import joblib
import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin

from backend.config import MODELS_DIR
from backend.detectors.common import (
    SUSPICIOUS_TLDS,
    clamp_risk_score,
    classify_risk_level,
)

URL_MODEL_PATH: Path = MODELS_DIR / "url_model.joblib"

URL_SUSPICIOUS_KEYWORDS = [
    "login",
    "signin",
    "sign-in",
    "verify",
    "verification",
    "account",
    "update",
    "secure",
    "security",
    "banking",
    "bank",
    "paypal",
    "amazon",
    "apple",
    "microsoft",
    "google",
    "netflix",
    "wallet",
    "confirm",
    "password",
    "webscr",
    "suspend",
    "recover",
    "auth",
    "authenticate",
    "billing",
    "invoice",
    "support",
    "service",
    "credential",
    "cmd",
    "token",
]

BRAND_KEYWORDS = [
    "paypal",
    "apple",
    "microsoft",
    "google",
    "amazon",
    "netflix",
    "facebook",
    "instagram",
    "chase",
    "wellsfargo",
    "bankofamerica",
    "citibank",
    "dropbox",
    "linkedin",
    "dhl",
    "fedex",
]

URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rb.gy",
    "adf.ly",
    "bit.do",
    "cutt.ly",
    "shorturl.at",
    "rebrand.ly",
    "tiny.cc",
}

NUMERIC_FEATURE_NAMES = [
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "num_dots",
    "num_hyphens",
    "num_underscores",
    "num_slashes",
    "num_question_marks",
    "num_equals",
    "num_at_symbols",
    "num_ampersands",
    "num_digits",
    "digit_ratio",
    "letter_ratio",
    "special_char_count",
    "num_subdomains",
    "has_https",
    "has_http_only",
    "uses_ip_address",
    "has_explicit_port",
    "suspicious_keyword_count",
    "url_encoding_count",
    "has_punycode",
    "is_shortener",
    "has_suspicious_tld",
    "num_query_params",
    "hostname_entropy",
    "url_entropy",
    "has_double_slash_in_path",
    "brand_in_subdomain",
    "tld_length",
    "hyphen_in_hostname",
    "digits_in_hostname",
]


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_ip_hostname(hostname: str) -> bool:
    if not hostname:
        return False
    host = hostname.strip("[]")
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    # Check integer/hex obfuscated IPv4 like 0x7f000001
    if re.fullmatch(r"0x[0-9a-fA-F]+", host):
        return True
    return False


def strip_url_scheme(raw_url: str) -> str:
    """
    Lowercase and strip leading http://, https://, and www. prefixes (plus trailing
    slash) for ML vectorization so models learn genuine domain/path/query patterns
    rather than dataset-specific scheme or www. collection artifacts.
    """
    cleaned = (raw_url or "").strip().lower()
    cleaned = re.sub(r"^https?://", "", cleaned)
    cleaned = re.sub(r"^www\.", "", cleaned)
    cleaned = cleaned.rstrip("/")
    return cleaned


def normalize_url_for_parsing(raw_url: str) -> tuple[str, bool]:
    """
    Prepare a URL string for static urllib parsing without making any network calls.
    Returns (url_with_scheme, had_explicit_scheme).
    """
    cleaned = (raw_url or "").strip()
    if not cleaned:
        return "", False
    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", cleaned):
        return cleaned, True
    return "http://" + cleaned, False


def extract_url_features(raw_url: str) -> dict[str, Any]:
    """Extract static lexical and structural features from a URL string."""
    original = (raw_url or "").strip()
    parsed_input, had_scheme = normalize_url_for_parsing(original)
    try:
        parsed = urlparse(parsed_input)
        scheme = (parsed.scheme or "").lower()
        netloc = parsed.netloc or ""
        hostname = (parsed.hostname or "").lower()
        path = parsed.path or ""
        query = parsed.query or ""
        try:
            has_explicit_port = int(parsed.port is not None)
        except ValueError:
            has_explicit_port = 1  # Malformed explicit port is itself a strong anomaly
    except ValueError:
        scheme = ""
        netloc = ""
        hostname = ""
        path = original
        query = ""
        has_explicit_port = 0

    url_len = len(original)
    host_len = len(hostname)
    path_len = len(path)
    query_len = len(query)

    num_dots = original.count(".")
    num_hyphens = original.count("-")
    num_underscores = original.count("_")
    num_slashes = original.count("/")
    num_question = original.count("?")
    num_equals = original.count("=")
    num_at = original.count("@")
    num_amp = original.count("&")
    num_digits = sum(ch.isdigit() for ch in original)
    num_letters = sum(ch.isalpha() for ch in original)
    digit_ratio = num_digits / url_len if url_len else 0.0
    letter_ratio = num_letters / url_len if url_len else 0.0
    special_chars = sum(not ch.isalnum() for ch in original)

    uses_ip = _is_ip_hostname(hostname)
    host_parts = [p for p in hostname.split(".") if p]
    tld = "." + host_parts[-1] if len(host_parts) >= 2 and not uses_ip else ""
    tld_length = len(host_parts[-1]) if len(host_parts) >= 2 and not uses_ip else 0
    num_subdomains = max(0, len(host_parts) - 2) if not uses_ip else 0

    has_https = int(had_scheme and scheme == "https")
    has_http_only = int(had_scheme and scheme == "http")

    low_url = original.lower()
    matched_keywords = [kw for kw in URL_SUSPICIOUS_KEYWORDS if kw in low_url]
    suspicious_keyword_count = len(matched_keywords)

    encoded_matches = re.findall(r"%[0-9a-fA-F]{2}", original)
    url_encoding_count = len(encoded_matches)
    has_punycode = int("xn--" in hostname)
    is_shortener = int(hostname in URL_SHORTENERS or any(hostname.endswith("." + s) for s in URL_SHORTENERS))
    has_suspicious_tld = int(tld in SUSPICIOUS_TLDS)

    query_params = parse_qs(query, keep_blank_values=True)
    num_query_params = len(query_params)

    hostname_entropy = round(_shannon_entropy(hostname), 4)
    url_entropy = round(_shannon_entropy(original), 4)
    has_double_slash_in_path = int("//" in path)

    subdomain_part = ".".join(host_parts[:-2]) if len(host_parts) > 2 and not uses_ip else ""
    brand_in_subdomain = int(any(b in subdomain_part for b in BRAND_KEYWORDS))

    hyphen_in_hostname = hostname.count("-")
    digits_in_hostname = sum(ch.isdigit() for ch in hostname)

    numeric = {
        "url_length": url_len,
        "hostname_length": host_len,
        "path_length": path_len,
        "query_length": query_len,
        "num_dots": num_dots,
        "num_hyphens": num_hyphens,
        "num_underscores": num_underscores,
        "num_slashes": num_slashes,
        "num_question_marks": num_question,
        "num_equals": num_equals,
        "num_at_symbols": num_at,
        "num_ampersands": num_amp,
        "num_digits": num_digits,
        "digit_ratio": round(digit_ratio, 4),
        "letter_ratio": round(letter_ratio, 4),
        "special_char_count": special_chars,
        "num_subdomains": num_subdomains,
        "has_https": has_https,
        "has_http_only": has_http_only,
        "uses_ip_address": int(uses_ip),
        "has_explicit_port": has_explicit_port,
        "suspicious_keyword_count": suspicious_keyword_count,
        "url_encoding_count": url_encoding_count,
        "has_punycode": has_punycode,
        "is_shortener": is_shortener,
        "has_suspicious_tld": has_suspicious_tld,
        "num_query_params": num_query_params,
        "hostname_entropy": hostname_entropy,
        "url_entropy": url_entropy,
        "has_double_slash_in_path": has_double_slash_in_path,
        "brand_in_subdomain": brand_in_subdomain,
        "tld_length": tld_length,
        "hyphen_in_hostname": hyphen_in_hostname,
        "digits_in_hostname": digits_in_hostname,
    }

    return {
        "numeric": numeric,
        "scheme": scheme if had_scheme else "unspecified",
        "hostname": hostname,
        "netloc": netloc,
        "path": path,
        "tld": tld or "Unavailable",
        "matched_keywords": matched_keywords[:8],
        "is_plausible_url": bool(hostname and ("." in hostname or uses_ip) and " " not in original),
    }


class UrlNumericFeatureTransformer(BaseEstimator, TransformerMixin):
    """Scikit-learn transformer converting raw URL strings to a dense lexical feature matrix."""

    def fit(self, X: Iterable[str], y: Any = None) -> "UrlNumericFeatureTransformer":
        return self

    def transform(self, X: Iterable[str]) -> np.ndarray:
        rows = []
        for url in X:
            feats = extract_url_features(strip_url_scheme(str(url)))["numeric"]
            rows.append([float(feats[name]) for name in NUMERIC_FEATURE_NAMES])
        return np.asarray(rows, dtype=np.float64)


_model_lock = threading.Lock()
_cached_artifact: Optional[dict[str, Any]] = None


def load_url_model(force_reload: bool = False) -> dict[str, Any]:
    """Load the serialized URL scanner model once and reuse it."""
    global _cached_artifact
    with _model_lock:
        if _cached_artifact is not None and not force_reload:
            return _cached_artifact
        if not URL_MODEL_PATH.exists():
            raise FileNotFoundError(
                f"URL scanner model not found at {URL_MODEL_PATH}. "
                "Run backend/training/train_url.py first."
            )
        _cached_artifact = joblib.load(URL_MODEL_PATH)
        return _cached_artifact


def get_url_model_status() -> dict[str, Any]:
    """Return readiness and metadata for the URL scanner model."""
    if not URL_MODEL_PATH.exists():
        return {
            "module": "url",
            "ready": False,
            "model_name": None,
            "model_version": None,
            "error": "Model file not found. Run training script.",
        }
    try:
        artifact = load_url_model()
        return {
            "module": "url",
            "ready": True,
            "model_name": artifact.get("model_name", "Unknown"),
            "model_version": artifact.get("model_version", "1.0.0"),
            "dataset_name": artifact.get("dataset_name", "Unavailable"),
        }
    except Exception as exc:
        return {
            "module": "url",
            "ready": False,
            "model_name": None,
            "model_version": None,
            "error": str(exc),
        }


def analyze_url(url: str) -> dict[str, Any]:
    """
    Perform static defensive URL analysis using extracted lexical features
    and the trained machine-learning model.
    """
    start = time.perf_counter()
    cleaned_url = (url or "").strip()
    if not cleaned_url:
        raise ValueError("URL cannot be empty.")

    feat_bundle = extract_url_features(cleaned_url)
    num = feat_bundle["numeric"]

    if not feat_bundle["is_plausible_url"]:
        raise ValueError("Please enter a valid URL containing a hostname or IP address (no spaces).")

    artifact = load_url_model()
    pipeline = artifact["pipeline"]
    model_name = artifact.get("model_name", "URL Lexical + N-Gram Classifier")
    model_version = artifact.get("model_version", "1.0.0")

    # Normalize URL slightly for model input if scheme was omitted
    model_input_url = cleaned_url
    proba = pipeline.predict_proba([model_input_url])[0]
    model_score = float(proba[1])

    # Build human-readable static indicators (and bounded heuristic adjustment)
    indicators: list[str] = []
    heuristic_points = 0

    if num["uses_ip_address"]:
        indicators.append("Raw IP address used as hostname instead of a domain name")
        heuristic_points += 10
    if num["num_at_symbols"] > 0:
        indicators.append("Contains '@' symbol which can obscure the actual destination host")
        heuristic_points += 8
    if num["has_punycode"]:
        indicators.append("Punycode (xn--) domain detected (potential homograph spoofing)")
        heuristic_points += 7
    if num["has_suspicious_tld"]:
        indicators.append(f"Uses commonly abused top-level domain ({feat_bundle['tld']})")
        heuristic_points += 6
    if num["brand_in_subdomain"]:
        indicators.append("Recognized brand keyword appears in subdomain rather than primary domain")
        heuristic_points += 7
    if num["num_subdomains"] >= 3:
        indicators.append(f"Excessive subdomain depth ({num['num_subdomains']} subdomains)")
        heuristic_points += 4
    if num["url_length"] >= 90:
        indicators.append(f"Unusually long URL ({num['url_length']} characters)")
        heuristic_points += 3
    if num["suspicious_keyword_count"] >= 2:
        indicators.append(
            "Multiple sensitive or credential-related keywords in URL "
            f"({', '.join(feat_bundle['matched_keywords'][:4])})"
        )
        heuristic_points += 5
    elif num["suspicious_keyword_count"] == 1:
        indicators.append(f"Sensitive keyword in URL ({feat_bundle['matched_keywords'][0]})")
        heuristic_points += 2
    if num["url_encoding_count"] >= 3:
        indicators.append(f"Heavy URL percent-encoding detected ({num['url_encoding_count']} encoded sequences)")
        heuristic_points += 4
    if num["is_shortener"]:
        indicators.append("URL shortener domain obscures the final destination")
        heuristic_points += 5
    if num["has_double_slash_in_path"]:
        indicators.append("Additional '//' redirection sequence detected in URL path")
        heuristic_points += 4
    if num["has_http_only"]:
        indicators.append("Uses unencrypted HTTP scheme")
        heuristic_points += 2
    if num["has_explicit_port"]:
        indicators.append("Explicit non-standard port specified in URL")
        heuristic_points += 3

    heuristic_points = min(15, heuristic_points)

    has_strong_signal = bool(
        num["uses_ip_address"]
        or num["num_at_symbols"] > 0
        or num["has_punycode"]
        or num["brand_in_subdomain"]
        or num["has_suspicious_tld"]
    )

    if model_score < 0.25 and not has_strong_signal:
        risk_score = clamp_risk_score(model_score * 100.0)
    else:
        risk_score = clamp_risk_score(model_score * 85.0 + heuristic_points)

    is_uncertain = (0.45 <= model_score <= 0.55) and not has_strong_signal and len(indicators) == 0
    risk_level = classify_risk_level(risk_score, is_uncertain=is_uncertain)

    if is_uncertain:
        verdict = "Uncertain"
        explanation = (
            "Static lexical analysis produced an inconclusive score near the decision boundary. "
            "Verify the destination carefully before visiting this link."
        )
    elif risk_level == "High risk":
        verdict = "High risk"
        explanation = (
            f"The URL classifier assigned a high risk score ({model_score:.2f}) based on static "
            "structural and lexical patterns commonly seen in malicious or phishing URLs. "
            "Avoid opening this link or entering credentials."
        )
    elif risk_level == "Suspicious":
        verdict = "Suspicious"
        explanation = (
            f"The URL shows moderate risk indicators (risk score {risk_score}/100, model score {model_score:.2f}). "
            "Confirm the authenticity of the domain before interacting with it."
        )
    else:
        verdict = "Low detected risk"
        explanation = (
            f"Static lexical analysis and the ML classifier assigned a low risk score ({model_score:.2f}). "
            "Note: static analysis does not visit the site and cannot guarantee a website is safe."
        )

    # Explicitly note HTTPS policy without treating it as proof of safety
    if num["has_https"]:
        indicators.append("Uses HTTPS transport (note: HTTPS does not guarantee a website is safe)")
    elif not indicators:
        indicators.append("No prominent malicious lexical URL patterns detected")

    duration = round(time.perf_counter() - start, 4)

    return {
        "module_type": "url",
        "verdict": verdict,
        "risk_score": risk_score,
        "model_score": round(model_score, 4),
        "risk_level": risk_level,
        "detected_indicators": indicators,
        "extracted_features": num,
        "metadata": {
            "scheme": feat_bundle["scheme"],
            "hostname": feat_bundle["hostname"],
            "tld": feat_bundle["tld"],
            "matched_keywords": feat_bundle["matched_keywords"],
            "static_analysis_only": True,
        },
        "explanation": explanation,
        "scoring_policy": (
            "Model score is the classifier's predicted malicious URL probability (0.00-1.00). "
            "Risk score (0-100) combines the scaled model score with a bounded static-indicator "
            "adjustment (up to +15 points). HTTPS is never treated as proof of safety."
        ),
        "model_name": model_name,
        "model_version": model_version,
        "analysis_duration": duration,
    }
