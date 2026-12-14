"""
Training & Evaluation Script — Email Spam Classification Model
(Integrated into Module Four: Email Analyzer).

Dataset:
    User-provided Email Spam Classification Dataset CSV
    (`backend/training/datasets/email_spam/emails.csv`, 5,172 rows x 3,002 cols:
    'Email No.', 3,000 bag-of-words term-frequency columns, and 'Prediction' [0/1]).

Methodology (strictly following zero-leakage ML best practices):
1. Load `emails.csv`, drop identifier column 'Email No.', verify no nulls/negative counts,
   remove conflicting-label feature vectors and exact duplicate rows.
2. Stratified 70% train / 15% validation / 15% independent test split BEFORE fitting
   any `TfidfTransformer` or classifier.
3. Establish naive majority baseline and compare 6 lightweight models on Validation:
   - Multinomial Naive Bayes (alpha=0.1)
   - Complement Naive Bayes (alpha=0.2)
   - TF-IDF + Logistic Regression (C=2.0 and C=5.0, class_weight='balanced')
   - TF-IDF + Calibrated Linear SVM (C=0.5 and C=1.0, class_weight='balanced')
   - Random Forest (n_estimators=250, balanced)
4. Verify 5-fold stratified CV stability on X_train for the selected model.
5. Evaluate ONCE on the held-out 15% Independent Test set (Accuracy, Precision, Recall,
   F1-score, PR-AUC, Confusion Matrix, FPR, FNR, and uncertain-band coverage).
6. Save serialized Joblib artifact (`pipeline` + exact ordered 3,000-word `vocabulary`)
   to `backend/models/email_spam_model.joblib` for real-time offline inference in
   `backend/detectors/email_analyzer.py`, and record metrics in SQLite `model_metrics`.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from scipy import sparse
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfTransformer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split
from sklearn.naive_bayes import ComplementNB, MultinomialNB
from sklearn.pipeline import Pipeline
from sklearn.svm import LinearSVC

PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT))

from backend import database
from backend.config import MODELS_DIR

LOCAL_SPAM_CSV = PROJECT_ROOT / "backend" / "training" / "datasets" / "email_spam" / "emails.csv"
DATASET_NAME = "emails.csv (Email Spam Classification Dataset — 3,000-Word BoW)"
DATASET_SOURCE = "Local dataset: backend/training/datasets/email_spam/emails.csv"
MODEL_VERSION = "2.1.0"
OUTPUT_PATH = MODELS_DIR / "email_spam_model.joblib"


def load_and_clean_dataset() -> tuple[sparse.csr_matrix, np.ndarray, list[str], dict[str, Any]]:
    if not LOCAL_SPAM_CSV.exists():
        raise FileNotFoundError(f"Email spam CSV not found at {LOCAL_SPAM_CSV}")

    print(f"[Email Spam] Loading dataset: {LOCAL_SPAM_CSV} ...")
    df = pd.read_csv(LOCAL_SPAM_CSV)
    initial_rows = len(df)

    # Identify ID, target, and vocabulary columns cleanly
    target_col = "Prediction" if "Prediction" in df.columns else df.columns[-1]
    id_cols = [c for c in df.columns if c.lower() in {"email no.", "email_no", "id", "unnamed: 0"}]
    vocab_cols = [c for c in df.columns if c not in set(id_cols + [target_col])]

    null_total = int(df[vocab_cols + [target_col]].isna().sum().sum())
    if null_total > 0:
        df = df.dropna(subset=[target_col]).copy()
        df[vocab_cols] = df[vocab_cols].fillna(0)

    df[target_col] = df[target_col].astype(int)
    # Clip any invalid negative word counts safely to 0
    X_df = df[vocab_cols].clip(lower=0)
    y_series = df[target_col]

    # Deduplicate identical feature vectors & remove conflicting-label duplicates
    row_hashes = pd.util.hash_pandas_object(X_df, index=False)
    tmp = pd.DataFrame({"h": row_hashes, "y": y_series})
    conflicts = tmp.groupby("h")["y"].nunique()
    conflict_hashes = set(conflicts[conflicts > 1].index)
    conflicting_rows = int(tmp["h"].isin(conflict_hashes).sum())

    keep_mask = ~tmp["h"].isin(conflict_hashes)
    tmp_clean = tmp[keep_mask]
    dedup_indices = tmp_clean.drop_duplicates(subset=["h"]).index
    duplicate_rows = int(len(tmp_clean) - len(dedup_indices))

    X_clean = sparse.csr_matrix(X_df.loc[dedup_indices].to_numpy(dtype=np.float32))
    y_clean = y_series.loc[dedup_indices].to_numpy(dtype=np.int64)

    summary = {
        "initial_rows": initial_rows,
        "vocab_size": len(vocab_cols),
        "null_cells": null_total,
        "conflicting_label_rows_dropped": conflicting_rows,
        "duplicate_rows_dropped": duplicate_rows,
        "final_unique_rows": int(len(y_clean)),
        "class_distribution": {int(k): int(v) for k, v in pd.Series(y_clean).value_counts().to_dict().items()},
    }
    print(
        f"[Email Spam] Cleaned: {initial_rows} raw -> {len(y_clean)} unique emails "
        f"({len(vocab_cols)} vocab features, conflicts={conflicting_rows}, dupes={duplicate_rows}). "
        f"Class balance (0=Ham, 1=Spam): {summary['class_distribution']}"
    )
    return X_clean, y_clean, vocab_cols, summary


def build_candidates() -> list[tuple[str, Pipeline]]:
    return [
        (
            "Multinomial Naive Bayes (alpha=0.1)",
            Pipeline([
                ("tfidf", TfidfTransformer(sublinear_tf=True)),
                ("clf", MultinomialNB(alpha=0.1)),
            ]),
        ),
        (
            "Complement Naive Bayes (alpha=0.2)",
            Pipeline([
                ("tfidf", TfidfTransformer(sublinear_tf=True)),
                ("clf", ComplementNB(alpha=0.2)),
            ]),
        ),
        (
            "TF-IDF + Logistic Regression (C=2.0)",
            Pipeline([
                ("tfidf", TfidfTransformer(sublinear_tf=True)),
                ("clf", LogisticRegression(C=2.0, max_iter=1000, class_weight="balanced", random_state=42)),
            ]),
        ),
        (
            "TF-IDF + Logistic Regression (C=5.0)",
            Pipeline([
                ("tfidf", TfidfTransformer(sublinear_tf=True)),
                ("clf", LogisticRegression(C=5.0, max_iter=1000, class_weight="balanced", random_state=42)),
            ]),
        ),
        (
            "TF-IDF + Calibrated Linear SVM (C=0.5)",
            Pipeline([
                ("tfidf", TfidfTransformer(sublinear_tf=True)),
                ("clf", CalibratedClassifierCV(
                    LinearSVC(C=0.5, class_weight="balanced", max_iter=3000, random_state=42),
                    cv=3,
                    method="sigmoid",
                )),
            ]),
        ),
        (
            "TF-IDF + Calibrated Linear SVM (C=1.0)",
            Pipeline([
                ("tfidf", TfidfTransformer(sublinear_tf=True)),
                ("clf", CalibratedClassifierCV(
                    LinearSVC(C=1.0, class_weight="balanced", max_iter=3000, random_state=42),
                    cv=3,
                    method="sigmoid",
                )),
            ]),
        ),
        (
            "Random Forest (n=250)",
            Pipeline([
                ("tfidf", TfidfTransformer(sublinear_tf=True)),
                ("clf", RandomForestClassifier(
                    n_estimators=250,
                    max_depth=32,
                    class_weight="balanced",
                    n_jobs=-1,
                    random_state=42,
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
    pr_auc = float(average_precision_score(y_true, y_proba))

    uncertain_mask = (y_proba >= 0.45) & (y_proba <= 0.55)
    decided_mask = ~uncertain_mask
    coverage = float(np.mean(decided_mask))
    decided_acc = (
        float(accuracy_score(y_true[decided_mask], y_pred[decided_mask]))
        if np.any(decided_mask)
        else 0.0
    )

    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "pr_auc": round(pr_auc, 4),
        "false_positive_rate": round(float(fpr), 4),
        "false_negative_rate": round(float(fnr), 4),
        "confusion_matrix": {
            "matrix": [[tn, fp], [fn, tp]],
            "tn": tn,
            "fp": fp,
            "fn": fn,
            "tp": tp,
            "pr_auc": round(pr_auc, 4),
            "total_test_samples": int(len(y_true)),
            "uncertain_band": [0.45, 0.55],
            "uncertain_count": int(np.sum(uncertain_mask)),
            "prediction_coverage": round(coverage, 4),
            "decided_only_accuracy": round(decided_acc, 4),
            "uncertain_handling": (
                "Standard metrics are computed across 100% of independent test emails at threshold 0.50; "
                "borderline [0.45, 0.55] predictions are tracked via prediction_coverage."
            ),
        },
    }


def main() -> dict[str, Any]:
    sys.stdout.reconfigure(line_buffering=True)
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    database.init_db()

    X, y, vocab_cols, cleaning_summary = load_and_clean_dataset()

    # Strict 70% train / 15% validation / 15% independent test split BEFORE fitting TF-IDF
    X_train, X_temp, y_train, y_temp = train_test_split(
        X, y, test_size=0.30, stratify=y, random_state=42
    )
    X_val, X_test, y_val, y_test = train_test_split(
        X_temp, y_temp, test_size=0.50, stratify=y_temp, random_state=42
    )
    print(f"[Email Spam] Split sizes -> Train: {X_train.shape[0]}, Val: {X_val.shape[0]}, Independent Test: {X_test.shape[0]}")

    maj = int(pd.Series(y_train).mode().iloc[0])
    naive_val_acc = float(accuracy_score(y_val, np.full_like(y_val, maj)))
    print(f"  [Baseline] Majority Class ({maj})               | ValAcc: {naive_val_acc:.4f} | ValF1: 0.0000")

    best_name = ""
    best_pipeline: Pipeline | None = None
    best_val_f1 = -1.0
    comparison: list[dict[str, Any]] = [
        {"model": f"Naive Majority Baseline (class={maj})", "val_accuracy": round(naive_val_acc, 4), "val_f1": 0.0}
    ]

    for name, pipe in build_candidates():
        t0 = time.perf_counter()
        pipe.fit(X_train, y_train)
        sec = round(time.perf_counter() - t0, 2)
        tr_acc = float(accuracy_score(y_train, (pipe.predict_proba(X_train)[:, 1] >= 0.5).astype(int)))
        val_proba = pipe.predict_proba(X_val)[:, 1]
        val_pred = (val_proba >= 0.5).astype(int)
        val_acc = float(accuracy_score(y_val, val_pred))
        val_f1 = float(f1_score(y_val, val_pred, zero_division=0))
        val_prauc = float(average_precision_score(y_val, val_proba))
        print(
            f"  [Val] {name:42s} | TrainAcc: {tr_acc:.4f} | ValAcc: {val_acc:.4f} "
            f"| ValF1: {val_f1:.4f} | PR-AUC: {val_prauc:.4f} | {sec:.2f}s"
        )
        comparison.append(
            {
                "model": name,
                "train_accuracy": round(tr_acc, 4),
                "val_accuracy": round(val_acc, 4),
                "val_f1": round(val_f1, 4),
                "val_pr_auc": round(val_prauc, 4),
                "fit_seconds": sec,
            }
        )
        if val_f1 > best_val_f1:
            best_val_f1 = val_f1
            best_name = name
            best_pipeline = pipe

    assert best_pipeline is not None
    print(f"\n[Email Spam] Selected best model on Validation: {best_name} (Val F1={best_val_f1:.4f})")

    # 5-fold stratified CV stability check on X_train
    fresh = dict(build_candidates())[best_name]
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    cv_f1 = cross_val_score(fresh, X_train, y_train, cv=cv, scoring="f1")
    print(f"[Email Spam] 5-Fold Train CV F1 stability: mean={cv_f1.mean():.4f} (+/- {cv_f1.std():.4f})")

    # Single-pass Independent Test evaluation
    test_proba = best_pipeline.predict_proba(X_test)[:, 1]
    test_metrics = compute_metrics(y_test, test_proba)
    print(
        f"[Email Spam] Independent Test Results ({len(y_test)} unseen emails) -> "
        f"Accuracy: {test_metrics['accuracy']*100:.2f}%, "
        f"Precision: {test_metrics['precision']*100:.2f}%, "
        f"Recall: {test_metrics['recall']*100:.2f}%, "
        f"F1: {test_metrics['f1_score']*100:.2f}%, "
        f"PR-AUC: {test_metrics['pr_auc']*100:.2f}%, "
        f"FPR: {test_metrics['false_positive_rate']*100:.2f}%, "
        f"FNR: {test_metrics['false_negative_rate']*100:.2f}%"
    )
    print(f"[Email Spam] Confusion Matrix: {test_metrics['confusion_matrix']['matrix']}")

    artifact = {
        "pipeline": best_pipeline,
        "vocabulary": vocab_cols,
        "model_name": best_name,
        "model_version": MODEL_VERSION,
        "dataset_name": DATASET_NAME,
        "dataset_source": DATASET_SOURCE,
        "cleaning_summary": cleaning_summary,
        "cv_f1_mean": round(float(cv_f1.mean()), 4),
        "cv_f1_std": round(float(cv_f1.std()), 4),
        "validation_comparison": comparison,
        "test_metrics": test_metrics,
    }
    joblib.dump(artifact, OUTPUT_PATH, compress=3)
    print(f"[Email Spam] Saved model artifact to {OUTPUT_PATH}")
    return test_metrics


if __name__ == "__main__":
    main()
