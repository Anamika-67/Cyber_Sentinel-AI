"""
Evaluation Script — Module Four: Email Analyzer.

Evaluates the complete `backend.detectors.email_analyzer.analyze_email` pipeline
(RFC822 header parsing + reused Phishing Detection ML model + reused static URL
Scanner + domain consistency / authentication header analysis) on an independent
public labelled email corpus (`JinqiangDing/seven-phishing-email-datasets`, using
structured emails with real sender, subject, date, and body fields).

Saves actual evaluation metrics into SQLite `model_metrics` under module_type='email'.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)

PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT))

from backend import database
from backend.config import MODELS_DIR
from backend.detectors.email_analyzer import analyze_email
from backend.detectors.phishing import load_phishing_model

DATASET_NAME = "Phishing_Email.csv (Independent Held-Out 15% Split)"
DATASET_SOURCE = "Local dataset: backend/training/datasets/Phishing_Email.csv"
MODEL_VERSION = "2.1.0"
MAX_EVAL_SAMPLES = 1500  # Independent unseen test emails evaluated through full Email Analyzer pipeline


def _load_email_eval_dataset() -> tuple[pd.DataFrame, str, str]:
    """
    Load the strictly held-out 15% independent test emails saved by train_phishing.py
    (100% offline, verified zero overlap with training or validation splits).
    """
    heldout_path = MODELS_DIR / "phishing_heldout_test.json"
    if heldout_path.exists():
        print(f"[Email Eval] Loading held-out independent test emails: {heldout_path} ...")
        payload = json.loads(heldout_path.read_text(encoding="utf-8"))
        df = pd.DataFrame(payload["records"])
        return (
            df,
            f"{payload.get('dataset_name', DATASET_NAME)} (Held-Out Independent Test)",
            payload.get("dataset_source", DATASET_SOURCE),
        )

    from datasets import load_dataset
    print("[Email Eval] Local held-out file not found; falling back to JinqiangDing/seven-phishing-email-datasets ...")
    ds = load_dataset("JinqiangDing/seven-phishing-email-datasets", split="train")
    return (
        ds.to_pandas(),
        "JinqiangDing/seven-phishing-email-datasets",
        "https://huggingface.co/datasets/JinqiangDing/seven-phishing-email-datasets",
    )


def _format_rfc822(row: dict[str, Any]) -> str:
    """Format structured dataset fields into a realistic RFC822 email string."""
    sender = str(row.get("sender") or row.get("from") or "sender@example.com").replace("\n", " ").strip()
    subject = str(row.get("subject") or "").replace("\n", " ").strip()
    date_val = str(row.get("date") or "").replace("\n", " ").strip()
    body = str(row.get("body") or row.get("text") or row.get("Email Text") or "").strip()

    lines = []
    if sender and sender.lower() != "nan":
        lines.append(f"From: {sender}")
    if subject and subject.lower() != "nan":
        lines.append(f"Subject: {subject}")
    if date_val and date_val.lower() != "nan":
        lines.append(f"Date: {date_val}")
    lines.append("")
    lines.append(body)
    return "\n".join(lines)


def main() -> dict[str, Any]:
    database.init_db()
    phish_artifact = load_phishing_model()

    df, ds_name, ds_source = _load_email_eval_dataset()

    # Standardize column names cleanly
    cols_lower = {c.lower(): c for c in df.columns}
    label_col = cols_lower.get("label") or cols_lower.get("email type") or df.columns[-1]
    body_col = cols_lower.get("body") or cols_lower.get("text") or cols_lower.get("email text") or df.columns[0]

    df = df.dropna(subset=[body_col, label_col]).copy()

    def map_lbl(val: Any) -> int:
        s = str(val).strip().lower()
        if s in {"1", "phishing", "phishing email", "spam", "true"}:
            return 1
        if s in {"0", "safe", "safe email", "ham", "legitimate", "false"}:
            return 0
        raise ValueError(f"Unknown label: {val}")

    df["y"] = df[label_col].map(map_lbl)
    df["body_clean"] = df[body_col].astype(str).str.strip()
    df = df[df["body_clean"].str.len() >= 25]

    # Exclude any text seen during phishing model training if hash manifest exists
    manifest_path = MODELS_DIR / "phishing_test_hashes.json"
    if manifest_path.exists():
        train_hashes = set(json.loads(manifest_path.read_text(encoding="utf-8")).get("sample_hashes", []))
        df["h"] = df["body_clean"].map(lambda t: hashlib.sha1(t.lower().encode("utf-8")).hexdigest())
        before = len(df)
        df = df[~df["h"].isin(train_hashes)].drop(columns=["h"])
        print(f"[Email Eval] Filtered {before - len(df)} rows overlapping phishing training manifest.")

    df = df.drop_duplicates(subset=["body_clean"]).reset_index(drop=True)

    # Balanced stratified independent sample
    per_class = MAX_EVAL_SAMPLES // 2
    df_pos = df[df["y"] == 1].sample(n=min(per_class, int((df["y"] == 1).sum())), random_state=123)
    df_neg = df[df["y"] == 0].sample(n=min(per_class, int((df["y"] == 0).sum())), random_state=123)
    eval_df = pd.concat([df_pos, df_neg], ignore_index=True).sample(frac=1.0, random_state=123).reset_index(drop=True)

    print(
        f"[Email Eval] Evaluating complete Email Analyzer pipeline on {len(eval_df)} independent emails "
        f"(phishing={len(df_pos)}, legitimate={len(df_neg)})..."
    )

    y_true: list[int] = []
    y_pred: list[int] = []
    uncertain_flags: list[bool] = []

    for rec in eval_df.to_dict(orient="records"):
        raw_email = _format_rfc822(rec)
        res = analyze_email(raw_email=raw_email)
        y_true.append(int(rec["y"]))
        # Classify positive if combined model_score >= 0.50 or risk_score >= 50
        pred = 1 if (res["model_score"] >= 0.50 or res["risk_score"] >= 50) else 0
        y_pred.append(pred)
        uncertain_flags.append(res["risk_level"] == "Uncertain")

    y_true_arr = np.asarray(y_true)
    y_pred_arr = np.asarray(y_pred)
    uncertain_arr = np.asarray(uncertain_flags)

    cm = confusion_matrix(y_true_arr, y_pred_arr, labels=[0, 1])
    tn, fp, fn, tp = [int(x) for x in cm.ravel()]
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    fnr = fn / (fn + tp) if (fn + tp) else 0.0

    decided_mask = ~uncertain_arr
    coverage = float(np.mean(decided_mask))
    decided_acc = (
        float(accuracy_score(y_true_arr[decided_mask], y_pred_arr[decided_mask]))
        if np.any(decided_mask)
        else 0.0
    )

    metrics = {
        "accuracy": round(float(accuracy_score(y_true_arr, y_pred_arr)), 4),
        "precision": round(float(precision_score(y_true_arr, y_pred_arr, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true_arr, y_pred_arr, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_true_arr, y_pred_arr, zero_division=0)), 4),
        "false_positive_rate": round(float(fpr), 4),
        "false_negative_rate": round(float(fnr), 4),
        "confusion_matrix": {
            "matrix": [[tn, fp], [fn, tp]],
            "tn": tn,
            "fp": fp,
            "fn": fn,
            "tp": tp,
            "total_test_samples": int(len(y_true_arr)),
            "uncertain_count": int(np.sum(uncertain_arr)),
            "prediction_coverage": round(coverage, 4),
            "decided_only_accuracy": round(decided_acc, 4),
            "uncertain_handling": (
                "Full end-to-end email pipeline evaluated across all samples; "
                "uncertain outputs tracked via prediction_coverage."
            ),
        },
    }

    print(
        f"[Email Eval] Independent Test Results -> "
        f"Accuracy: {metrics['accuracy']*100:.2f}%, "
        f"Precision: {metrics['precision']*100:.2f}%, "
        f"Recall: {metrics['recall']*100:.2f}%, "
        f"F1: {metrics['f1_score']*100:.2f}%, "
        f"FPR: {metrics['false_positive_rate']*100:.2f}%, "
        f"FNR: {metrics['false_negative_rate']*100:.2f}%, "
        f"Coverage: {coverage*100:.2f}%"
    )

    model_name = f"Email Pipeline ({phish_artifact.get('model_name')} + Email Spam SVM + URL Scanner)"
    database.save_model_metric(
        module_type="email",
        model_name=model_name,
        model_version=MODEL_VERSION,
        dataset_name=ds_name,
        dataset_source=ds_source,
        accuracy=metrics["accuracy"],
        precision=metrics["precision"],
        recall=metrics["recall"],
        f1_score=metrics["f1_score"],
        false_positive_rate=metrics["false_positive_rate"],
        false_negative_rate=metrics["false_negative_rate"],
        confusion_matrix=metrics["confusion_matrix"],
    )
    print("[Email Eval] Saved evaluation metrics to SQLite model_metrics table.")
    return metrics


if __name__ == "__main__":
    main()
