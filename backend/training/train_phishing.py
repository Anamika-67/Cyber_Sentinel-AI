"""
Training & Evaluation Script — Module One: Phishing Detection.

Dataset:
    Publicly available labelled phishing/legitimate message corpus
    (`zefang-liu/phishing-email-dataset` on Hugging Face).

Methodology:
1. Load dataset, remove missing/empty texts and exact duplicates.
2. Stratified 70% train / 15% validation / 15% independent test split BEFORE
   fitting any TF-IDF vectorizer (prevents data leakage).
3. Compare lightweight supervised classifiers on validation split:
   - Logistic Regression (with C tuning & class balancing)
   - Complement / Multinomial Naive Bayes (with alpha tuning)
   - Calibrated Linear Support Vector Machine (with C tuning & class balancing)
4. Select best model strictly using validation results.
5. Evaluate ONCE on the held-out 15% independent test set and compute
   Accuracy, Precision, Recall, F1-score, Confusion Matrix, FPR, FNR, and
   prediction coverage (handling uncertain borderline predictions transparently).
6. Save serialized model via Joblib to backend/models/phishing_model.joblib and
   store genuine evaluation metrics in SQLite `model_metrics`.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from datasets import load_dataset
from sklearn.calibration import CalibratedClassifierCV
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from sklearn.naive_bayes import ComplementNB, MultinomialNB
from sklearn.pipeline import Pipeline
from sklearn.svm import LinearSVC

PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT))

from backend import database
from backend.config import MODELS_DIR
from backend.detectors.common import normalize_text

DATASET_NAME = "zefang-liu/phishing-email-dataset"
DATASET_SOURCE = "https://huggingface.co/datasets/zefang-liu/phishing-email-dataset"
MODEL_VERSION = "1.0.0"
OUTPUT_PATH = MODELS_DIR / "phishing_model.joblib"
SPLIT_MANIFEST_PATH = MODELS_DIR / "phishing_test_hashes.json"


def load_and_clean_dataset() -> pd.DataFrame:
    print(f"[Phishing] Loading public dataset: {DATASET_NAME} ...")
    ds = load_dataset(DATASET_NAME, split="train")
    df = ds.to_pandas()

    # Detect text and label columns robustly
    text_col = next((c for c in df.columns if "text" in c.lower()), df.columns[0])
    label_col = next((c for c in df.columns if "type" in c.lower() or "label" in c.lower()), df.columns[-1])

    df = df[[text_col, label_col]].rename(columns={text_col: "text", label_col: "raw_label"})
    initial_rows = len(df)
    df = df.dropna(subset=["text", "raw_label"])
    df["text"] = df["text"].astype(str).map(normalize_text)
    df = df[df["text"].str.len() >= 15]
    df = df[df["text"].str.lower() != "empty"]

    # Map label to binary (1 = phishing, 0 = legitimate)
    def map_label(val: Any) -> int:
        s = str(val).strip().lower()
        if s in {"1", "phishing", "phishing email", "spam", "malicious", "true"}:
            return 1
        if s in {"0", "safe", "safe email", "ham", "legitimate", "benign", "false"}:
            return 0
        raise ValueError(f"Unexpected label value: {val}")

    df["label"] = df["raw_label"].map(map_label)
    df["dedup_key"] = df["text"].str.lower()
    df = df.drop_duplicates(subset=["dedup_key"]).drop(columns=["dedup_key", "raw_label"]).reset_index(drop=True)

    print(
        f"[Phishing] Cleaned dataset: {len(df)} unique samples "
        f"(dropped {initial_rows - len(df)} null/short/duplicate rows). "
        f"Class distribution: {df['label'].value_counts().to_dict()}"
    )
    return df


def build_candidates() -> list[tuple[str, Pipeline]]:
    """Build candidate lightweight TF-IDF + classifier pipelines."""
    tfidf_params = dict(
        lowercase=True,
        strip_accents="unicode",
        ngram_range=(1, 2),
        min_df=2,
        max_df=0.95,
        max_features=40000,
        sublinear_tf=True,
    )
    return [
        (
            "Logistic Regression (C=2.0)",
            Pipeline([
                ("tfidf", TfidfVectorizer(**tfidf_params)),
                ("clf", LogisticRegression(C=2.0, max_iter=1000, class_weight="balanced", random_state=42)),
            ]),
        ),
        (
            "Logistic Regression (C=4.0)",
            Pipeline([
                ("tfidf", TfidfVectorizer(**tfidf_params)),
                ("clf", LogisticRegression(C=4.0, max_iter=1000, class_weight="balanced", random_state=42)),
            ]),
        ),
        (
            "Multinomial Naive Bayes (alpha=0.1)",
            Pipeline([
                ("tfidf", TfidfVectorizer(**tfidf_params)),
                ("clf", MultinomialNB(alpha=0.1)),
            ]),
        ),
        (
            "Complement Naive Bayes (alpha=0.2)",
            Pipeline([
                ("tfidf", TfidfVectorizer(**tfidf_params)),
                ("clf", ComplementNB(alpha=0.2)),
            ]),
        ),
        (
            "Calibrated Linear SVM (C=0.5)",
            Pipeline([
                ("tfidf", TfidfVectorizer(**tfidf_params)),
                ("clf", CalibratedClassifierCV(
                    LinearSVC(C=0.5, class_weight="balanced", random_state=42),
                    cv=3,
                    method="sigmoid",
                )),
            ]),
        ),
        (
            "Calibrated Linear SVM (C=1.0)",
            Pipeline([
                ("tfidf", TfidfVectorizer(**tfidf_params)),
                ("clf", CalibratedClassifierCV(
                    LinearSVC(C=1.0, class_weight="balanced", random_state=42),
                    cv=3,
                    method="sigmoid",
                )),
            ]),
        ),
    ]


def compute_metrics(y_true: np.ndarray, y_proba: np.ndarray) -> dict[str, Any]:
    y_pred = (y_proba >= 0.5).astype(int)
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = [int(x) for x in cm.ravel()]

    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    fnr = fn / (fn + tp) if (fn + tp) else 0.0

    # Report uncertain band coverage transparently (probabilities in [0.45, 0.55])
    uncertain_mask = (y_proba >= 0.45) & (y_proba <= 0.55)
    uncertain_count = int(np.sum(uncertain_mask))
    decided_mask = ~uncertain_mask
    coverage = float(np.mean(decided_mask))
    decided_accuracy = (
        float(accuracy_score(y_true[decided_mask], y_pred[decided_mask]))
        if np.any(decided_mask)
        else 0.0
    )

    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "false_positive_rate": round(float(fpr), 4),
        "false_negative_rate": round(float(fnr), 4),
        "confusion_matrix": {
            "matrix": [[tn, fp], [fn, tp]],
            "tn": tn,
            "fp": fp,
            "fn": fn,
            "tp": tp,
            "total_test_samples": int(len(y_true)),
            "uncertain_band": [0.45, 0.55],
            "uncertain_count": uncertain_count,
            "prediction_coverage": round(coverage, 4),
            "decided_only_accuracy": round(decided_accuracy, 4),
            "uncertain_handling": (
                "Standard metrics are computed across 100% of test samples using threshold 0.50; "
                "borderline [0.45, 0.55] samples are also tracked separately as prediction_coverage."
            ),
        },
    }


def main() -> dict[str, Any]:
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    database.init_db()

    df = load_and_clean_dataset()
    X = df["text"].to_numpy()
    y = df["label"].to_numpy()

    # Strict 70% train / 15% validation / 15% independent test split BEFORE vectorization
    X_train, X_temp, y_train, y_temp = train_test_split(
        X, y, test_size=0.30, stratify=y, random_state=42
    )
    X_val, X_test, y_val, y_test = train_test_split(
        X_temp, y_temp, test_size=0.50, stratify=y_temp, random_state=42
    )

    print(
        f"[Phishing] Split sizes -> Train: {len(X_train)}, Val: {len(X_val)}, Independent Test: {len(X_test)}"
    )

    best_name = ""
    best_pipeline: Pipeline | None = None
    best_val_f1 = -1.0
    comparison_table: list[dict[str, Any]] = []

    for name, pipe in build_candidates():
        pipe.fit(X_train, y_train)
        val_proba = pipe.predict_proba(X_val)[:, 1]
        val_pred = (val_proba >= 0.5).astype(int)
        val_acc = float(accuracy_score(y_val, val_pred))
        val_f1 = float(f1_score(y_val, val_pred, zero_division=0))
        print(f"  [Val] {name:38s} | Acc: {val_acc:.4f} | F1: {val_f1:.4f}")
        comparison_table.append({"model": name, "val_accuracy": round(val_acc, 4), "val_f1": round(val_f1, 4)})
        if val_f1 > best_val_f1:
            best_val_f1 = val_f1
            best_name = name
            best_pipeline = pipe

    assert best_pipeline is not None
    print(f"[Phishing] Selected best model on validation set: {best_name} (Val F1={best_val_f1:.4f})")

    # Independent test evaluation (single pass, no tuning on test set)
    test_proba = best_pipeline.predict_proba(X_test)[:, 1]
    test_metrics = compute_metrics(y_test, test_proba)
    print(
        f"[Phishing] Independent Test Results -> "
        f"Accuracy: {test_metrics['accuracy']*100:.2f}%, "
        f"Precision: {test_metrics['precision']*100:.2f}%, "
        f"Recall: {test_metrics['recall']*100:.2f}%, "
        f"F1: {test_metrics['f1_score']*100:.2f}%, "
        f"FPR: {test_metrics['false_positive_rate']*100:.2f}%, "
        f"FNR: {test_metrics['false_negative_rate']*100:.2f}%"
    )

    artifact = {
        "pipeline": best_pipeline,
        "model_name": f"TF-IDF + {best_name}",
        "model_version": MODEL_VERSION,
        "dataset_name": DATASET_NAME,
        "dataset_source": DATASET_SOURCE,
        "validation_comparison": comparison_table,
        "test_metrics": test_metrics,
    }
    joblib.dump(artifact, OUTPUT_PATH, compress=3)
    print(f"[Phishing] Saved model artifact to {OUTPUT_PATH}")

    # Save training hashes so downstream email evaluation can avoid any overlap
    import hashlib
    train_hashes = [hashlib.sha1(t.lower().encode("utf-8")).hexdigest() for t in X_train]
    SPLIT_MANIFEST_PATH.write_text(json.dumps({"train_count": len(train_hashes), "sample_hashes": train_hashes[:5000]}), encoding="utf-8")

    database.save_model_metric(
        module_type="phishing",
        model_name=artifact["model_name"],
        model_version=MODEL_VERSION,
        dataset_name=DATASET_NAME,
        dataset_source=DATASET_SOURCE,
        accuracy=test_metrics["accuracy"],
        precision=test_metrics["precision"],
        recall=test_metrics["recall"],
        f1_score=test_metrics["f1_score"],
        false_positive_rate=test_metrics["false_positive_rate"],
        false_negative_rate=test_metrics["false_negative_rate"],
        confusion_matrix=test_metrics["confusion_matrix"],
    )
    print("[Phishing] Saved evaluation metrics to SQLite model_metrics table.")
    return test_metrics


if __name__ == "__main__":
    main()
