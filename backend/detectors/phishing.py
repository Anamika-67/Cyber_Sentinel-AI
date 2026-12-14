"""
Module One: Phishing Detection.

Uses a trained Scikit-learn TF-IDF + supervised classifier serialized with Joblib
along with supporting lexical/content indicators (urgency, credential requests,
suspicious keywords, embedded URLs, and optional sender checks).

Model prediction score (model_score in [0.0, 1.0]) is kept strictly separate
from the application-level risk score (risk_score in [0, 100]).
"""

from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Any, Optional

import joblib

from backend.config import MODELS_DIR
from backend.detectors.common import (
    clamp_risk_score,
    classify_risk_level,
    extract_text_indicators,
    normalize_text,
)

PHISHING_MODEL_PATH: Path = MODELS_DIR / "phishing_model.joblib"

_model_lock = threading.Lock()
_cached_artifact: Optional[dict[str, Any]] = None


def load_phishing_model(force_reload: bool = False) -> dict[str, Any]:
    """Load the serialized phishing ML model once and reuse it in memory."""
    global _cached_artifact
    with _model_lock:
        if _cached_artifact is not None and not force_reload:
            return _cached_artifact
        if not PHISHING_MODEL_PATH.exists():
            raise FileNotFoundError(
                f"Phishing detection model not found at {PHISHING_MODEL_PATH}. "
                "Run backend/training/train_phishing.py first."
            )
        _cached_artifact = joblib.load(PHISHING_MODEL_PATH)
        return _cached_artifact


def get_phishing_model_status() -> dict[str, Any]:
    """Return readiness and metadata for the phishing detection model."""
    if not PHISHING_MODEL_PATH.exists():
        return {
            "module": "phishing",
            "ready": False,
            "model_name": None,
            "model_version": None,
            "error": "Model file not found. Run training script.",
        }
    try:
        artifact = load_phishing_model()
        return {
            "module": "phishing",
            "ready": True,
            "model_name": artifact.get("model_name", "Unknown"),
            "model_version": artifact.get("model_version", "1.0.0"),
            "dataset_name": artifact.get("dataset_name", "Unavailable"),
        }
    except Exception as exc:
        return {
            "module": "phishing",
            "ready": False,
            "model_name": None,
            "model_version": None,
            "error": str(exc),
        }


def analyze_phishing_text(text: str, sender: str = "") -> dict[str, Any]:
    """
    Analyze a suspicious message or text using the trained ML classifier and
    supporting rule-based indicators.
    """
    start = time.perf_counter()
    cleaned_text = normalize_text(text)
    cleaned_sender = (sender or "").strip()

    if not cleaned_text:
        raise ValueError("Message text cannot be empty.")

    artifact = load_phishing_model()
    pipeline = artifact["pipeline"]
    model_name = artifact.get("model_name", "TF-IDF + Classifier")
    model_version = artifact.get("model_version", "1.0.0")

    # Model prediction probability for the positive (phishing) class
    proba = pipeline.predict_proba([cleaned_text])[0]
    model_score = float(proba[1])

    # Supporting indicator extraction (kept separate from model_score)
    ind_info = extract_text_indicators(cleaned_text, cleaned_sender)
    indicators: list[str] = list(ind_info["indicators"])

    # Compute transparent heuristic adjustment (capped at +18 points)
    heuristic_points = 0
    if ind_info["urgency_matches"]:
        heuristic_points += 6
    if ind_info["credential_matches"]:
        heuristic_points += 7
    if len(ind_info["keyword_matches"]) >= 2:
        heuristic_points += 3
    elif len(ind_info["keyword_matches"]) == 1:
        heuristic_points += 1
    if ind_info["embedded_urls"]:
        heuristic_points += 2
        if any(
            "Unencrypted HTTP" in i or "IP-address" in i or "abused top-level" in i
            for i in indicators
        ):
            heuristic_points += 3
    if ind_info["sender_suspicious"]:
        heuristic_points += 4
    heuristic_points = min(18, heuristic_points)

    word_count = len(cleaned_text.split())
    has_strong_signal = bool(
        ind_info["urgency_matches"]
        or ind_info["credential_matches"]
        or ind_info["sender_suspicious"]
        or any("IP-address" in i or "abused top-level" in i for i in indicators)
    )

    # Calculate application-level risk score (0..100)
    if model_score < 0.25 and not has_strong_signal:
        risk_score = clamp_risk_score(model_score * 100.0)
    else:
        risk_score = clamp_risk_score(model_score * 82.0 + heuristic_points)

    # Determine whether evidence is insufficient -> Uncertain
    is_uncertain = (
        word_count < 3 and 0.35 <= model_score <= 0.65 and not has_strong_signal
    ) or (0.45 <= model_score <= 0.55 and not indicators and word_count < 8)

    risk_level = classify_risk_level(risk_score, is_uncertain=is_uncertain)

    if is_uncertain:
        verdict = "Uncertain"
        explanation = (
            "The submitted message is too brief or ambiguous for a reliable phishing "
            "classification. Provide the complete message text or full email context "
            "before taking any action."
        )
    elif risk_level == "High risk":
        verdict = "Likely Phishing"
        explanation = (
            f"The machine-learning classifier assigned a high phishing score ({model_score:.2f}) "
            "and the message exhibits characteristics commonly associated with phishing attempts. "
            "Do not click links or share credentials without independent verification."
        )
    elif risk_level == "Suspicious":
        verdict = "Suspicious Message"
        explanation = (
            f"The analysis produced a moderate risk score ({risk_score}/100, model score {model_score:.2f}). "
            "Review the detected indicators carefully and verify the sender through a trusted channel."
        )
    else:
        verdict = "Low Detected Risk"
        explanation = (
            f"The machine-learning model assigned a low phishing score ({model_score:.2f}) with minimal "
            "phishing indicators. Note: low detected risk does not guarantee that a message is safe."
        )

    if not indicators:
        indicators.append("No strong lexical phishing indicators detected in message text")

    duration = round(time.perf_counter() - start, 4)

    extracted_features = {
        "character_count": len(cleaned_text),
        "word_count": word_count,
        "sender_provided": bool(cleaned_sender),
        "embedded_url_count": len(ind_info["embedded_urls"]),
        "urgency_indicator_count": len(ind_info["urgency_matches"]),
        "credential_indicator_count": len(ind_info["credential_matches"]),
        "suspicious_keyword_count": len(ind_info["keyword_matches"]),
        "heuristic_adjustment": heuristic_points,
    }

    return {
        "module_type": "phishing",
        "verdict": verdict,
        "risk_score": risk_score,
        "model_score": round(model_score, 4),
        "risk_level": risk_level,
        "detected_indicators": indicators,
        "extracted_features": extracted_features,
        "metadata": {
            "sender": cleaned_sender or "Not provided",
            "embedded_urls": ind_info["embedded_urls"],
            "urgency_matches": ind_info["urgency_matches"],
            "credential_matches": ind_info["credential_matches"],
            "keyword_matches": ind_info["keyword_matches"],
        },
        "explanation": explanation,
        "scoring_policy": (
            "Model score is the classifier's predicted phishing probability (0.00-1.00). "
            "Risk score (0-100) combines the scaled model score with a bounded indicator adjustment "
            "(up to +18 points) mapped to 0-34 Low detected risk, 35-64 Suspicious, 65-100 High risk."
        ),
        "model_name": model_name,
        "model_version": model_version,
        "analysis_duration": duration,
    }
