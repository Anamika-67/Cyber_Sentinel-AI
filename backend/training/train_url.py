"""
Training & Evaluation Script — Module Three: Defensive URL Scanner.

Dataset:
    Publicly available labelled benign/phishing URL dataset
    (`pirocheto/phishing-url` on Hugging Face).

Methodology:
1. Load raw URL strings and binary labels, remove nulls and exact duplicates.
2. Stratified 70% train / 15% validation / 15% independent test split BEFORE
   fitting any scaler or character n-gram vectorizer (zero leakage).
3. Compare lightweight models on the validation split:
   - Random Forest (on 34 static lexical/structural URL features)
   - Logistic Regression (on static lexical features + char n-gram TF-IDF)
   - Calibrated Linear SVM (on static lexical features + char n-gram TF-IDF)
4. Select best model on validation results, evaluate ONCE on independent test set.
5. Save serialized Joblib artifact to backend/models/url_model.joblib and record
   genuine evaluation metrics in SQLite `model_metrics`.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from datasets import load_dataset
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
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
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.svm import LinearSVC

PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT))

from backend import database
from backend.config import MODELS_DIR
from backend.detectors.url_scanner import UrlNumericFeatureTransformer

DATASET_NAME = "pirocheto/phishing-url"
DATASET_SOURCE = "https://huggingface.co/datasets/pirocheto/phishing-url"
MODEL_VERSION = "1.0.0"
OUTPUT_PATH = MODELS_DIR / "url_model.joblib"


def load_and_clean_dataset() -> pd.DataFrame:
    print(f"[URL] Loading public dataset: {DATASET_NAME} ...")
    ds = load_dataset(DATASET_NAME)
    frames = [ds[split_name].to_pandas() for split_name in ds.keys()]
    df = pd.concat(frames, ignore_index=True)

    url_col = next((c for c in df.columns if "url" in c.lower()), df.columns[0])
    label_col = next(
        (c for c in df.columns if c.lower() in {"status", "label", "class", "type", "phishing"}),
        df.columns[-1],
    )

    df = df[[url_col, label_col]].rename(columns={url_col: "url", label_col: "raw_label"})
    initial_rows = len(df)
    df = df.dropna(subset=["url", "raw_label"])
    df["url"] = df["url"].astype(str).str.strip()
    df = df[df["url"].str.len() >= 4]

    def map_label(val: Any) -> int:
        s = str(val).strip().lower()
        if s in {"1", "phishing", "malicious", "bad", "defacement", "malware", "true"}:
            return 1
        if s in {"0", "legitimate", "benign", "good", "safe", "false"}:
            return 0
        raise ValueError(f"Unexpected URL label: {val}")

    df["label"] = df["raw_label"].map(map_label)
    df["dedup_key"] = df["url"].str.lower()
    df = df.drop_duplicates(subset=["dedup_key"]).drop(columns=["dedup_key", "raw_label"]).reset_index(drop=True)

    print(
        f"[URL] Cleaned dataset: {len(df)} unique URLs "
        f"(dropped {initial_rows - len(df)} null/duplicate rows). "
        f"Class distribution: {df['label'].value_counts().to_dict()}"
    )
    return df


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
                analyzer="char_wb",
                ngram_range=(3, 5),
                min_df=2,
                max_features=35000,
                sublinear_tf=True,
                lowercase=True,
            ),
        ),
    ])


def build_candidates() -> list[tuple[str, Pipeline]]:
    return [
        (
            "Random Forest (Lexical, n=250)",
            Pipeline([
                ("extract", UrlNumericFeatureTransformer()),
                ("clf", RandomForestClassifier(
                    n_estimators=250,
                    max_depth=24,
                    min_samples_leaf=2,
                    class_weight="balanced",
                    n_jobs=-1,
                    random_state=42,
                )),
            ]),
        ),
        (
            "Logistic Regression (Lexical + Char TF-IDF, C=2.0)",
            Pipeline([
                ("features", _make_hybrid_features()),
                ("clf", LogisticRegression(C=2.0, max_iter=1500, class_weight="balanced", random_state=42)),
            ]),
        ),
        (
            "Logistic Regression (Lexical + Char TF-IDF, C=4.0)",
            Pipeline([
                ("features", _make_hybrid_features()),
                ("clf", LogisticRegression(C=4.0, max_iter=1500, class_weight="balanced", random_state=42)),
            ]),
        ),
        (
            "Calibrated Linear SVM (Lexical + Char TF-IDF, C=0.5)",
            Pipeline([
                ("features", _make_hybrid_features()),
                ("clf", CalibratedClassifierCV(
                    LinearSVC(C=0.5, class_weight="balanced", max_iter=3000, random_state=42),
                    cv=3,
                    method="sigmoid",
                )),
            ]),
        ),
        (
            "Calibrated Linear SVM (Lexical + Char TF-IDF, C=1.0)",
            Pipeline([
                ("features", _make_hybrid_features()),
                ("clf", CalibratedClassifierCV(
                    LinearSVC(C=1.0, class_weight="balanced", max_iter=3000, random_state=42),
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
    X = df["url"].to_numpy()
    y = df["label"].to_numpy()

    # Strict 70% train / 15% validation / 15% independent test split BEFORE fitting
    X_train, X_temp, y_train, y_temp = train_test_split(
        X, y, test_size=0.30, stratify=y, random_state=42
    )
    X_val, X_test, y_val, y_test = train_test_split(
        X_temp, y_temp, test_size=0.50, stratify=y_temp, random_state=42
    )

    print(
        f"[URL] Split sizes -> Train: {len(X_train)}, Val: {len(X_val)}, Independent Test: {len(X_test)}"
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
        print(f"  [Val] {name:52s} | Acc: {val_acc:.4f} | F1: {val_f1:.4f}")
        comparison_table.append({"model": name, "val_accuracy": round(val_acc, 4), "val_f1": round(val_f1, 4)})
        if val_f1 > best_val_f1:
            best_val_f1 = val_f1
            best_name = name
            best_pipeline = pipe

    assert best_pipeline is not None
    print(f"[URL] Selected best model on validation set: {best_name} (Val F1={best_val_f1:.4f})")

    test_proba = best_pipeline.predict_proba(X_test)[:, 1]
    test_metrics = compute_metrics(y_test, test_proba)
    print(
        f"[URL] Independent Test Results -> "
        f"Accuracy: {test_metrics['accuracy']*100:.2f}%, "
        f"Precision: {test_metrics['precision']*100:.2f}%, "
        f"Recall: {test_metrics['recall']*100:.2f}%, "
        f"F1: {test_metrics['f1_score']*100:.2f}%, "
        f"FPR: {test_metrics['false_positive_rate']*100:.2f}%, "
        f"FNR: {test_metrics['false_negative_rate']*100:.2f}%"
    )

    artifact = {
        "pipeline": best_pipeline,
        "model_name": best_name,
        "model_version": MODEL_VERSION,
        "dataset_name": DATASET_NAME,
        "dataset_source": DATASET_SOURCE,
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
