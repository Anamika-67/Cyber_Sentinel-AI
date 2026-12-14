"""
Training & Evaluation Script — Module One: Phishing Detection (Emails & Messages).

Dataset:
    User-provided labelled phishing/legitimate email corpus
    (`backend/training/datasets/Phishing_Email.csv`, 18,650 rows).

Methodology (strictly following zero-leakage ML best practices):
1. Load dataset, inspect and drop null/empty/placeholder ('empty') rows,
   remove conflicting-label texts and exact/case-insensitive duplicates.
2. Stratified 70% train / 15% validation / 15% independent test split BEFORE
   fitting any TF-IDF vectorizer (prevents data leakage).
3. Establish a naive majority-class baseline, then compare lightweight
   supervised classifiers on the validation split:
   - Logistic Regression (C=2.0 and C=4.0, class_weight='balanced')
   - Multinomial & Complement Naive Bayes (alpha tuning)
   - Calibrated Linear Support Vector Machine (C=0.5 and C=1.0, balanced)
4. Select best model strictly using validation results and check 5-fold CV
   stability + train-vs-val gap for overfitting detection.
5. Evaluate ONCE on the held-out 15% independent test set (Accuracy, Precision,
   Recall, F1-score, PR-AUC, Confusion Matrix, FPR, FNR, prediction coverage,
   and slice-based error analysis by length & URL presence).
6. Save serialized model via Joblib to backend/models/phishing_model.joblib,
   save exact held-out test split for end-to-end Email Analyzer evaluation,
   and store genuine evaluation metrics in SQLite `model_metrics`.
"""

from __future__ import annotations

import hashlib
import json
import sys
import time
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.feature_extraction.text import TfidfVectorizer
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
from backend.detectors.common import extract_urls_from_text, normalize_text

LOCAL_EMAIL_DATASET_PATH = PROJECT_ROOT / "backend" / "training" / "datasets" / "Phishing_Email.csv"
LOCAL_SMS_DATASET_PATH = PROJECT_ROOT / "backend" / "training" / "datasets" / "sms_phishing" / "Dataset_5971.csv"
DATASET_NAME = "Phishing_Email.csv + Dataset_5971.csv (Email & SMS Phishing)"
DATASET_SOURCE = "Local datasets: Phishing_Email.csv & sms_phishing/Dataset_5971.csv"
MODEL_VERSION = "2.0.0"
OUTPUT_PATH = MODELS_DIR / "phishing_model.joblib"
SPLIT_MANIFEST_PATH = MODELS_DIR / "phishing_test_hashes.json"
HELD_OUT_TEST_PATH = MODELS_DIR / "phishing_heldout_test.json"


def _map_label(val: Any) -> int:
    s = str(val).strip().lower()
    if s in {"1", "phishing", "phishing email", "smishing", "spam", "malicious", "true"}:
        return 1
    if s in {"0", "safe", "safe email", "ham", "legitimate", "benign", "false"}:
        return 0
    raise ValueError(f"Unexpected label value: {val}")


def _clean_single_corpus(
    raw_df: pd.DataFrame,
    text_col: str,
    label_col: str,
    channel: str,
    min_chars: int,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    df = raw_df[[text_col, label_col]].rename(columns={text_col: "text", label_col: "raw_label"}).copy()
    initial_rows = len(df)
    null_text_rows = int(df["text"].isna().sum())
    null_label_rows = int(df["raw_label"].isna().sum())

    df = df.dropna(subset=["text", "raw_label"]).copy()
    df["text"] = df["text"].astype(str).map(normalize_text)

    placeholder_empty_rows = int((df["text"].str.lower() == "empty").sum())
    df = df[df["text"].str.lower() != "empty"]

    short_rows = int((df["text"].str.len() < min_chars).sum())
    df = df[df["text"].str.len() >= min_chars]

    df["label"] = df["raw_label"].map(_map_label)
    df["channel"] = channel
    df["dedup_key"] = df["text"].str.lower()

    label_counts_per_text = df.groupby("dedup_key")["label"].nunique()
    conflicting_keys = set(label_counts_per_text[label_counts_per_text > 1].index)
    conflicting_rows = int(df["dedup_key"].isin(conflicting_keys).sum())
    if conflicting_keys:
        df = df[~df["dedup_key"].isin(conflicting_keys)]

    before_dedup = len(df)
    df = df.drop_duplicates(subset=["dedup_key"]).drop(columns=["raw_label"]).reset_index(drop=True)
    duplicate_rows = before_dedup - len(df)

    stats = {
        "channel": channel,
        "initial_rows": initial_rows,
        "null_text_rows": null_text_rows,
        "null_label_rows": null_label_rows,
        "placeholder_empty_rows": placeholder_empty_rows,
        "short_rows_dropped": short_rows,
        "conflicting_label_rows_dropped": conflicting_rows,
        "duplicate_rows_dropped": duplicate_rows,
        "clean_unique_rows": int(len(df)),
        "class_distribution": {int(k): int(v) for k, v in df["label"].value_counts().to_dict().items()},
    }
    return df, stats


def load_and_clean_dataset() -> tuple[pd.DataFrame, dict[str, Any]]:
    frames: list[pd.DataFrame] = []
    corpus_stats: dict[str, Any] = {}

    if LOCAL_EMAIL_DATASET_PATH.exists():
        print(f"[Phishing] Loading Email Phishing dataset: {LOCAL_EMAIL_DATASET_PATH} ...")
        email_raw = pd.read_csv(LOCAL_EMAIL_DATASET_PATH)
        text_col = next((c for c in email_raw.columns if "text" in c.lower()), email_raw.columns[0])
        label_col = next((c for c in email_raw.columns if "type" in c.lower() or "label" in c.lower()), email_raw.columns[-1])
        email_df, email_stats = _clean_single_corpus(email_raw, text_col, label_col, channel="email", min_chars=15)
        frames.append(email_df)
        corpus_stats["email"] = email_stats
        print(
            f"[Phishing] Email corpus: {email_stats['initial_rows']} raw -> {email_stats['clean_unique_rows']} unique clean "
            f"(balance 0/1: {email_stats['class_distribution']})"
        )

    if LOCAL_SMS_DATASET_PATH.exists():
        print(f"[Phishing] Loading SMS Phishing dataset: {LOCAL_SMS_DATASET_PATH} ...")
        try:
            sms_raw = pd.read_csv(LOCAL_SMS_DATASET_PATH)
        except UnicodeDecodeError:
            sms_raw = pd.read_csv(LOCAL_SMS_DATASET_PATH, encoding="latin-1")
        text_col = next((c for c in sms_raw.columns if "text" in c.lower()), sms_raw.columns[1])
        label_col = next((c for c in sms_raw.columns if "label" in c.lower()), sms_raw.columns[0])
        sms_df, sms_stats = _clean_single_corpus(sms_raw, text_col, label_col, channel="sms", min_chars=5)
        frames.append(sms_df)
        corpus_stats["sms"] = sms_stats
        print(
            f"[Phishing] SMS corpus: {sms_stats['initial_rows']} raw -> {sms_stats['clean_unique_rows']} unique clean "
            f"(balance 0/1: {sms_stats['class_distribution']})"
        )

    if not frames:
        from datasets import load_dataset
        print("[Phishing] Local CSVs not found; falling back to Hugging Face zefang-liu/phishing-email-dataset ...")
        hf_raw = load_dataset("zefang-liu/phishing-email-dataset", split="train").to_pandas()
        email_df, email_stats = _clean_single_corpus(hf_raw, "Email Text", "Email Type", channel="email", min_chars=15)
        frames.append(email_df)
        corpus_stats["email"] = email_stats

    combined = pd.concat(frames, ignore_index=True)
    # Cross-corpus deduplication & conflict removal
    cross_conflicts = combined.groupby("dedup_key")["label"].nunique()
    conflict_keys = set(cross_conflicts[cross_conflicts > 1].index)
    if conflict_keys:
        combined = combined[~combined["dedup_key"].isin(conflict_keys)]
    combined = combined.drop_duplicates(subset=["dedup_key"]).drop(columns=["dedup_key"]).reset_index(drop=True)

    cleaning_summary = {
        "corpora": corpus_stats,
        "final_unique_rows": int(len(combined)),
        "channel_counts": {str(k): int(v) for k, v in combined["channel"].value_counts().to_dict().items()},
        "class_distribution": {int(k): int(v) for k, v in combined["label"].value_counts().to_dict().items()},
    }
    print(
        f"[Phishing] Combined clean dataset: {len(combined)} unique samples "
        f"| Channels: {cleaning_summary['channel_counts']} "
        f"| Labels (0=Safe, 1=Phishing/Smishing): {cleaning_summary['class_distribution']}"
    )
    return combined, cleaning_summary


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


def compute_metrics(
    y_true: np.ndarray,
    y_proba: np.ndarray,
    texts: np.ndarray | None = None,
    channels: np.ndarray | None = None,
) -> dict[str, Any]:
    y_pred = (y_proba >= 0.5).astype(int)
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = [int(x) for x in cm.ravel()]

    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    fnr = fn / (fn + tp) if (fn + tp) else 0.0
    pr_auc = float(average_precision_score(y_true, y_proba))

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

    slices: dict[str, Any] = {}
    if channels is not None:
        for ch in ("email", "sms"):
            mask = channels == ch
            cnt = int(np.sum(mask))
            if cnt > 0:
                cm_ch = confusion_matrix(y_true[mask], y_pred[mask], labels=[0, 1])
                c_tn, c_fp, c_fn, c_tp = [int(x) for x in cm_ch.ravel()]
                slices[f"channel_{ch}"] = {
                    "count": cnt,
                    "accuracy": round(float(accuracy_score(y_true[mask], y_pred[mask])), 4),
                    "precision": round(float(precision_score(y_true[mask], y_pred[mask], zero_division=0)), 4),
                    "recall": round(float(recall_score(y_true[mask], y_pred[mask], zero_division=0)), 4),
                    "f1": round(float(f1_score(y_true[mask], y_pred[mask], zero_division=0)), 4),
                    "fpr": round(float(c_fp / (c_fp + c_tn) if (c_fp + c_tn) else 0.0), 4),
                    "fnr": round(float(c_fn / (c_fn + c_tp) if (c_fn + c_tp) else 0.0), 4),
                }
    if texts is not None:
        lengths = np.array([len(t.split()) for t in texts])
        has_url = np.array([len(extract_urls_from_text(t)) > 0 for t in texts])
        slice_masks = {
            "short_msgs_lt_50w": lengths < 50,
            "medium_msgs_50_250w": (lengths >= 50) & (lengths <= 250),
            "long_msgs_gt_250w": lengths > 250,
            "with_embedded_urls": has_url,
            "without_embedded_urls": ~has_url,
        }
        for s_name, mask in slice_masks.items():
            cnt = int(np.sum(mask))
            if cnt > 0:
                slices[s_name] = {
                    "count": cnt,
                    "accuracy": round(float(accuracy_score(y_true[mask], y_pred[mask])), 4),
                    "f1": round(float(f1_score(y_true[mask], y_pred[mask], zero_division=0)), 4),
                }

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
            "uncertain_count": uncertain_count,
            "prediction_coverage": round(coverage, 4),
            "decided_only_accuracy": round(decided_accuracy, 4),
            "slice_analysis": slices,
            "uncertain_handling": (
                "Standard metrics are computed across 100% of test samples using threshold 0.50; "
                "borderline [0.45, 0.55] samples are also tracked separately as prediction_coverage."
            ),
        },
    }


def main() -> dict[str, Any]:
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    database.init_db()

    df, cleaning_summary = load_and_clean_dataset()
    X = df["text"].to_numpy()
    y = df["label"].to_numpy()
    ch = df["channel"].to_numpy()
    strat_key = np.array([f"{c}_{lbl}" for c, lbl in zip(ch, y)])

    # Strict 70% train / 15% validation / 15% independent test split stratified by (channel, label) BEFORE vectorization
    X_train, X_temp, y_train, y_temp, ch_train, ch_temp, sk_train, sk_temp = train_test_split(
        X, y, ch, strat_key, test_size=0.30, stratify=strat_key, random_state=42
    )
    X_val, X_test, y_val, y_test, ch_val, ch_test = train_test_split(
        X_temp, y_temp, ch_temp, test_size=0.50, stratify=sk_temp, random_state=42
    )

    print(
        f"[Phishing] Split sizes -> Train: {len(X_train)}, Val: {len(X_val)}, Independent Test: {len(X_test)}"
    )

    # Naive majority-class baseline on validation set
    majority_class = int(pd.Series(y_train).mode().iloc[0])
    naive_val_acc = float(accuracy_score(y_val, np.full_like(y_val, majority_class)))
    print(f"  [Baseline] Majority Class ({majority_class})             | Val Acc: {naive_val_acc:.4f} | Val F1: 0.0000")

    best_name = ""
    best_pipeline: Pipeline | None = None
    best_val_f1 = -1.0
    comparison_table: list[dict[str, Any]] = [
        {
            "model": f"Naive Majority Baseline (class={majority_class})",
            "train_accuracy": round(float(accuracy_score(y_train, np.full_like(y_train, majority_class))), 4),
            "val_accuracy": round(naive_val_acc, 4),
            "val_f1": 0.0,
            "fit_seconds": 0.0,
        }
    ]

    for name, pipe in build_candidates():
        t0 = time.perf_counter()
        pipe.fit(X_train, y_train)
        fit_sec = round(time.perf_counter() - t0, 2)
        train_acc = float(accuracy_score(y_train, (pipe.predict_proba(X_train)[:, 1] >= 0.5).astype(int)))
        val_proba = pipe.predict_proba(X_val)[:, 1]
        val_pred = (val_proba >= 0.5).astype(int)
        val_acc = float(accuracy_score(y_val, val_pred))
        val_f1 = float(f1_score(y_val, val_pred, zero_division=0))
        val_prauc = float(average_precision_score(y_val, val_proba))
        print(
            f"  [Val] {name:38s} | TrainAcc: {train_acc:.4f} | ValAcc: {val_acc:.4f} "
            f"| ValF1: {val_f1:.4f} | PR-AUC: {val_prauc:.4f} | {fit_sec:.2f}s"
        )
        comparison_table.append(
            {
                "model": name,
                "train_accuracy": round(train_acc, 4),
                "val_accuracy": round(val_acc, 4),
                "val_f1": round(val_f1, 4),
                "val_pr_auc": round(val_prauc, 4),
                "fit_seconds": fit_sec,
            }
        )
        if val_f1 > best_val_f1:
            best_val_f1 = val_f1
            best_name = name
            best_pipeline = pipe

    assert best_pipeline is not None
    print(f"[Phishing] Selected best model on validation set: {best_name} (Val F1={best_val_f1:.4f})")

    # 5-fold stratified CV stability check on X_train for selected model architecture
    best_candidate_fresh = dict(build_candidates())[best_name]
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    cv_f1_scores = cross_val_score(best_candidate_fresh, X_train, y_train, cv=cv, scoring="f1")
    print(
        f"[Phishing] 5-Fold Train CV F1 stability: mean={cv_f1_scores.mean():.4f} "
        f"(+/- {cv_f1_scores.std():.4f})"
    )

    # Independent test evaluation (single pass, zero tuning on test set)
    test_proba = best_pipeline.predict_proba(X_test)[:, 1]
    test_metrics = compute_metrics(y_test, test_proba, texts=X_test, channels=ch_test)
    print(
        f"[Phishing] Independent Test Results ({len(X_test)} unseen Email+SMS messages) -> "
        f"Accuracy: {test_metrics['accuracy']*100:.2f}%, "
        f"Precision: {test_metrics['precision']*100:.2f}%, "
        f"Recall: {test_metrics['recall']*100:.2f}%, "
        f"F1: {test_metrics['f1_score']*100:.2f}%, "
        f"PR-AUC: {test_metrics['pr_auc']*100:.2f}%, "
        f"FPR: {test_metrics['false_positive_rate']*100:.2f}%, "
        f"FNR: {test_metrics['false_negative_rate']*100:.2f}%"
    )
    print(f"[Phishing] Confusion Matrix: {test_metrics['confusion_matrix']['matrix']}")
    print(f"[Phishing] Slice Error Analysis: {json.dumps(test_metrics['confusion_matrix']['slice_analysis'], indent=2)}")

    artifact = {
        "pipeline": best_pipeline,
        "model_name": f"TF-IDF + {best_name}",
        "model_version": MODEL_VERSION,
        "dataset_name": DATASET_NAME,
        "dataset_source": DATASET_SOURCE,
        "cleaning_summary": cleaning_summary,
        "cv_f1_mean": round(float(cv_f1_scores.mean()), 4),
        "cv_f1_std": round(float(cv_f1_scores.std()), 4),
        "validation_comparison": comparison_table,
        "test_metrics": test_metrics,
    }
    joblib.dump(artifact, OUTPUT_PATH, compress=3)
    print(f"[Phishing] Saved model artifact to {OUTPUT_PATH}")

    # Save ALL training+validation hashes AND exact held-out EMAIL test split for zero-leakage Email Analyzer eval
    train_val_hashes = [
        hashlib.sha1(t.lower().encode("utf-8")).hexdigest()
        for t in np.concatenate([X_train, X_val])
    ]
    SPLIT_MANIFEST_PATH.write_text(
        json.dumps({"train_val_count": len(train_val_hashes), "sample_hashes": train_val_hashes}),
        encoding="utf-8",
    )
    email_test_records = [
        {"text": str(txt), "label": int(lbl)}
        for txt, lbl, c in zip(X_test, y_test, ch_test)
        if c == "email"
    ]
    HELD_OUT_TEST_PATH.write_text(
        json.dumps(
            {
                "dataset_name": "Phishing_Email.csv (Held-Out 15% Email Test Split)",
                "dataset_source": "Local dataset: backend/training/datasets/Phishing_Email.csv",
                "count": len(email_test_records),
                "records": email_test_records,
            }
        ),
        encoding="utf-8",
    )
    print(f"[Phishing] Saved held-out independent Email test split ({len(email_test_records)} emails) to {HELD_OUT_TEST_PATH}")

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
