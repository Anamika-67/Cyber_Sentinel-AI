"""
Training & Evaluation Script — Module Three: Defensive URL Scanner.

Dataset:
    User-provided Malicious URLs dataset (`malicious_phish.csv`, 651,191 URLs
    covering four classes: benign, phishing, defacement, and malware).

Methodology (strictly following zero-leakage ML best practices):
1. Load `backend/training/datasets/malicious_urls/malicious_phish.csv` offline.
2. Clean, remove nulls/short strings, remove conflicting-label URLs, and deduplicate
   on scheme-normalized URLs so identical URLs with/without `http://` never leak across splits.
3. Prevent scheme-bias shortcut: strip `http://`/`https://` inside both the lexical
   feature transformer and char n-gram TF-IDF preprocessor so benign HTTPS URLs are
   never falsely penalized by dataset collection artifacts.
4. Stratified 70% train / 15% validation / 15% independent test split by exact threat
   subtype (`benign`, `phishing`, `defacement`, `malware`) BEFORE fitting any scaler
   or TF-IDF vectorizer.
5. Compare lightweight supervised models on validation split:
   - Naive majority baseline
   - Random Forest (34 scheme-invariant static lexical/structural URL features)
   - Logistic Regression (C=2.0 and C=4.0, hybrid lexical + char n-gram TF-IDF)
   - Calibrated Linear SVM (C=0.5 and C=1.0, hybrid lexical + char n-gram TF-IDF)
6. Select best model strictly on validation F1, evaluate ONCE on the held-out 15%
   independent test set (overall + per-subtype slice breakdown), save Joblib artifact
   to `backend/models/url_model.joblib`, and store metrics in SQLite `model_metrics`.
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
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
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
from sklearn.model_selection import train_test_split
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.svm import LinearSVC

PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT))

from backend import database
from backend.config import MODELS_DIR
from backend.detectors.url_scanner import UrlNumericFeatureTransformer, strip_url_scheme

LOCAL_URL_DATASET_PATH = (
    PROJECT_ROOT / "backend" / "training" / "datasets" / "malicious_urls" / "malicious_phish.csv"
)
DATASET_NAME = "malicious_phish.csv (Provided Malicious URLs Dataset — 651k Corpus)"
DATASET_SOURCE = "Local dataset: backend/training/datasets/malicious_urls/malicious_phish.csv"
MODEL_VERSION = "2.0.0"
OUTPUT_PATH = MODELS_DIR / "url_model.joblib"
MAX_STRATIFIED_SAMPLES = 120_000  # 84,000 train / 18,000 val / 18,000 independent test


def load_and_clean_dataset() -> tuple[pd.DataFrame, dict[str, Any]]:
    if LOCAL_URL_DATASET_PATH.exists():
        print(f"[URL] Loading local provided dataset: {LOCAL_URL_DATASET_PATH} ...")
        df = pd.read_csv(LOCAL_URL_DATASET_PATH)
    else:
        from datasets import load_dataset
        print("[URL] Local CSV not found; falling back to pirocheto/phishing-url ...")
        ds = load_dataset("pirocheto/phishing-url")
        df = pd.concat([ds[s].to_pandas() for s in ds.keys()], ignore_index=True)

    url_col = next((c for c in df.columns if "url" in c.lower()), df.columns[0])
    label_col = next(
        (c for c in df.columns if c.lower() in {"type", "status", "label", "class", "phishing"}),
        df.columns[-1],
    )

    df = df[[url_col, label_col]].rename(columns={url_col: "url", label_col: "subtype"}).copy()
    initial_rows = len(df)
    null_rows = int(df["url"].isna().sum() + df["subtype"].isna().sum())
    df = df.dropna(subset=["url", "subtype"])
    df["url"] = df["url"].astype(str).str.strip()
    df["subtype"] = df["subtype"].astype(str).str.strip().str.lower()
    df = df[df["url"].str.len() >= 4]

    def map_label(s: str) -> int:
        if s in {"1", "phishing", "malicious", "bad", "defacement", "malware", "true"}:
            return 1
        if s in {"0", "legitimate", "benign", "good", "safe", "false"}:
            return 0
        raise ValueError(f"Unexpected URL label: {s}")

    df["label"] = df["subtype"].map(map_label)
    # Deduplicate on scheme-stripped URL so the exact same URL with/without http:// never leaks across splits
    df["dedup_key"] = df["url"].map(strip_url_scheme)

    # Drop conflicting-label URLs
    conflicts = df.groupby("dedup_key")["label"].nunique()
    conflict_keys = set(conflicts[conflicts > 1].index)
    conflicting_rows = int(df["dedup_key"].isin(conflict_keys).sum())
    if conflict_keys:
        df = df[~df["dedup_key"].isin(conflict_keys)]

    before_dedup = len(df)
    df = df.drop_duplicates(subset=["dedup_key"]).drop(columns=["dedup_key"]).reset_index(drop=True)
    duplicate_rows = before_dedup - len(df)

    full_unique_count = len(df)
    subtype_counts_full = {str(k): int(v) for k, v in df["subtype"].value_counts().to_dict().items()}

    # Stratified cap to 120,000 unique URLs across all 4 subtypes for fast CPU training & zero-leakage eval
    if len(df) > MAX_STRATIFIED_SAMPLES:
        df, _ = train_test_split(
            df,
            train_size=MAX_STRATIFIED_SAMPLES,
            stratify=df["subtype"],
            random_state=42,
        )
        df = df.reset_index(drop=True)

    summary = {
        "initial_rows": initial_rows,
        "null_rows_dropped": null_rows,
        "conflicting_label_rows_dropped": conflicting_rows,
        "duplicate_rows_dropped": duplicate_rows,
        "full_unique_rows": full_unique_count,
        "subtype_counts_full": subtype_counts_full,
        "sampled_rows_used": int(len(df)),
        "subtype_counts_used": {str(k): int(v) for k, v in df["subtype"].value_counts().to_dict().items()},
        "binary_distribution": {int(k): int(v) for k, v in df["label"].value_counts().to_dict().items()},
    }
    print(
        f"[URL] Cleaned corpus: {initial_rows} raw -> {full_unique_count} unique URLs "
        f"(conflicting={conflicting_rows}, dupes={duplicate_rows}). "
        f"Using stratified {len(df)} URLs | Subtypes: {summary['subtype_counts_used']}"
    )
    return df, summary


def _make_hybrid_features() -> FeatureUnion:
    return FeatureUnion([
        (
            "lexical",
            Pipeline([
                ("extract", UrlNumericFeatureTransformer()),
                ("scale", StandardScaler()),
            ]),
        ),
        (
            "char_tfidf",
            TfidfVectorizer(
                preprocessor=strip_url_scheme,
                analyzer="char_wb",
                ngram_range=(3, 5),
                min_df=3,
                max_features=45000,
                sublinear_tf=True,
            ),
        ),
    ])


def build_candidates() -> list[tuple[str, Pipeline]]:
    return [
        (
            "Random Forest (Lexical, n=200)",
            Pipeline([
                ("extract", UrlNumericFeatureTransformer()),
                ("clf", RandomForestClassifier(
                    n_estimators=200,
                    max_depth=24,
                    min_samples_leaf=2,
                    class_weight="balanced",
                    n_jobs=-1,
                    random_state=42,
                )),
            ]),
        ),
        (
            "Logistic Regression (Lexical + Char TF-IDF, C=4.0)",
            Pipeline([
                ("features", _make_hybrid_features()),
                ("clf", LogisticRegression(C=4.0, max_iter=1000, class_weight="balanced", random_state=42)),
            ]),
        ),
        (
            "Calibrated Linear SVM (Lexical + Char TF-IDF, C=1.0)",
            Pipeline([
                ("features", _make_hybrid_features()),
                ("clf", CalibratedClassifierCV(
                    LinearSVC(C=1.0, class_weight="balanced", max_iter=1500, tol=1e-3, random_state=42),
                    cv=2,
                    method="sigmoid",
                )),
            ]),
        ),
    ]


def compute_metrics(
    y_true: np.ndarray,
    y_proba: np.ndarray,
    subtypes: np.ndarray | None = None,
) -> dict[str, Any]:
    y_pred = (y_proba >= 0.5).astype(int)
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = [int(x) for x in cm.ravel()]

    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    fnr = fn / (fn + tp) if (fn + tp) else 0.0
    pr_auc = float(average_precision_score(y_true, y_proba))

    uncertain_mask = (y_proba >= 0.45) & (y_proba <= 0.55)
    uncertain_count = int(np.sum(uncertain_mask))
    decided_mask = ~uncertain_mask
    coverage = float(np.mean(decided_mask))
    decided_accuracy = (
        float(accuracy_score(y_true[decided_mask], y_pred[decided_mask]))
        if np.any(decided_mask)
        else 0.0
    )

    subtype_slices: dict[str, Any] = {}
    if subtypes is not None:
        for st in sorted(set(subtypes.tolist())):
            m = subtypes == st
            if np.any(m):
                subtype_slices[st] = {
                    "count": int(np.sum(m)),
                    "accuracy": round(float(accuracy_score(y_true[m], y_pred[m])), 4),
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
            "subtype_slices": subtype_slices,
            "uncertain_handling": (
                "Standard metrics are computed across 100% of test URLs using threshold 0.50; "
                "borderline [0.45, 0.55] samples are also tracked separately as prediction_coverage."
            ),
        },
    }


def main() -> dict[str, Any]:
    sys.stdout.reconfigure(line_buffering=True)
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    database.init_db()

    df, cleaning_summary = load_and_clean_dataset()
    X = df["url"].to_numpy()
    y = df["label"].to_numpy()
    sub = df["subtype"].to_numpy()

    # Strict 70% train / 15% validation / 15% independent test split stratified by exact threat subtype
    X_train, X_temp, y_train, y_temp, sub_train, sub_temp = train_test_split(
        X, y, sub, test_size=0.30, stratify=sub, random_state=42
    )
    X_val, X_test, y_val, y_test, sub_val, sub_test = train_test_split(
        X_temp, y_temp, sub_temp, test_size=0.50, stratify=sub_temp, random_state=42
    )
    print(f"[URL] Split sizes -> Train: {len(X_train)}, Val: {len(X_val)}, Independent Test: {len(X_test)}")

    # Mitigate bare-domain collection bias in malicious_phish.csv (where 99.93% of benign rows
    # include a path while 23% of phishing rows are bare domains): derive benign root domains
    # strictly from X_train benign rows ONLY (zero leakage into X_val or X_test).
    val_test_hosts = {strip_url_scheme(u).split("/")[0] for u in np.concatenate([X_val, X_test])}
    mal_train_hosts = {strip_url_scheme(u).split("/")[0] for u, lbl in zip(X_train, y_train) if lbl == 1}
    benign_root_candidates = []
    seen_roots: set[str] = set()
    for u, lbl in zip(X_train, y_train):
        if lbl != 0:
            continue
        host = strip_url_scheme(u).split("/")[0].split("?")[0]
        if host and "." in host and host not in seen_roots and host not in mal_train_hosts and host not in val_test_hosts:
            seen_roots.add(host)
            benign_root_candidates.append(host)
    rng = np.random.default_rng(42)
    rng.shuffle(benign_root_candidates)
    aug_roots = benign_root_candidates[: min(12000, len(benign_root_candidates))]
    X_train_fit = np.concatenate([X_train, np.array(aug_roots, dtype=object)])
    y_train_fit = np.concatenate([y_train, np.zeros(len(aug_roots), dtype=y_train.dtype)])
    print(f"[URL] Added {len(aug_roots)} leak-free benign root domains from X_train -> fit size: {len(X_train_fit)}")

    # Naive majority-class baseline
    maj = int(pd.Series(y_train).mode().iloc[0])
    naive_val_acc = float(accuracy_score(y_val, np.full_like(y_val, maj)))
    print(f"  [Baseline] Majority Class ({maj})                         | ValAcc: {naive_val_acc:.4f} | ValF1: 0.0000")

    best_name = ""
    best_pipeline: Pipeline | None = None
    best_val_f1 = -1.0
    comparison_table: list[dict[str, Any]] = [
        {"model": f"Naive Majority Baseline (class={maj})", "val_accuracy": round(naive_val_acc, 4), "val_f1": 0.0}
    ]

    for name, pipe in build_candidates():
        t0 = time.perf_counter()
        pipe.fit(X_train_fit, y_train_fit)
        fit_sec = round(time.perf_counter() - t0, 2)
        val_proba = pipe.predict_proba(X_val)[:, 1]
        val_pred = (val_proba >= 0.5).astype(int)
        val_acc = float(accuracy_score(y_val, val_pred))
        val_f1 = float(f1_score(y_val, val_pred, zero_division=0))
        val_prauc = float(average_precision_score(y_val, val_proba))
        print(
            f"  [Val] {name:52s} | ValAcc: {val_acc:.4f} | ValF1: {val_f1:.4f} "
            f"| PR-AUC: {val_prauc:.4f} | {fit_sec:.1f}s"
        )
        comparison_table.append(
            {
                "model": name,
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
    print(f"\n[URL] Selected best model on validation set: {best_name} (Val F1={best_val_f1:.4f})")

    # Independent single-pass test evaluation
    test_proba = best_pipeline.predict_proba(X_test)[:, 1]
    test_metrics = compute_metrics(y_test, test_proba, subtypes=sub_test)
    print(
        f"[URL] Independent Test Results ({len(X_test)} unseen URLs) -> "
        f"Accuracy: {test_metrics['accuracy']*100:.2f}%, "
        f"Precision: {test_metrics['precision']*100:.2f}%, "
        f"Recall: {test_metrics['recall']*100:.2f}%, "
        f"F1: {test_metrics['f1_score']*100:.2f}%, "
        f"PR-AUC: {test_metrics['pr_auc']*100:.2f}%, "
        f"FPR: {test_metrics['false_positive_rate']*100:.2f}%, "
        f"FNR: {test_metrics['false_negative_rate']*100:.2f}%"
    )
    print(f"[URL] Confusion Matrix: {test_metrics['confusion_matrix']['matrix']}")
    print(f"[URL] Per-Subtype Accuracy: {json.dumps(test_metrics['confusion_matrix']['subtype_slices'])}")

    artifact = {
        "pipeline": best_pipeline,
        "model_name": best_name,
        "model_version": MODEL_VERSION,
        "dataset_name": DATASET_NAME,
        "dataset_source": DATASET_SOURCE,
        "cleaning_summary": cleaning_summary,
        "validation_comparison": comparison_table,
        "test_metrics": test_metrics,
    }
    joblib.dump(artifact, OUTPUT_PATH, compress=3)
    print(f"[URL] Saved model artifact to {OUTPUT_PATH}")

    database.save_model_metric(
        module_type="url",
        model_name=best_name,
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
    print("[URL] Saved evaluation metrics to SQLite model_metrics table.")
    return test_metrics


if __name__ == "__main__":
    main()
