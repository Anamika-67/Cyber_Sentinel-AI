"""
Transfer Learning & Independent Evaluation Script — Module Two: Deepfake Detection
(Real Photograph vs. Deepfake / AI-Manipulated Image Detection).

Backbone:
  `prithivMLmods/Deep-Fake-Detector-v2-Model` (ViTForImageClassification, Apache-2.0)
  loaded locally from `backend/models/deepfake_v2_base/` for 100% offline CPU execution.

Dataset:
  - Primary Train/Val/Test: `Hemg/deepfake-and-real-images` (600 SHA-256 deduplicated
    balanced Real vs. Deepfake images; strict 70% Train / 15% Val / 15% Independent Test).
  - Cross-Dataset Out-of-Distribution Check: `saakshigupta/deepfake-detection-dataset-v3`
    (all 9 unique images held strictly outside training/validation).

Methodology (zero-leakage ML best practices):
  1. SHA-256 byte deduplication across all parquet shards.
  2. Stratified 70/15/15 split BEFORE any feature fitting or classification-head training.
  3. Extract frozen ViT [CLS] embeddings (768-D) once on CPU.
  4. Compare zero-shot pretrained ViT baseline vs. warm-started & fresh PyTorch transfer
     heads (AdamW + CosineAnnealingLR) strictly on the Validation split.
  5. Evaluate selected best model ONCE on the held-out 15% Independent Test split
     and on the 9 unique OOD images from deepfake-detection-dataset-v3.
  6. Enforce >= 88% quality gate before saving to `backend/models/deepfake_model/` and SQLite.
"""

from __future__ import annotations

import copy
import hashlib
import io
import json
import sys
import time
from pathlib import Path
from typing import Any

import numpy as np
import pyarrow.parquet as pq
import torch
import torch.nn as nn
from PIL import Image
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from transformers import AutoImageProcessor, AutoModelForImageClassification

PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT))

from backend import database
from backend.config import MODELS_DIR

BASE_MODEL_DIR = MODELS_DIR / "deepfake_v2_base"
DEEPFAKE_MODEL_DIR = MODELS_DIR / "deepfake_model"
DEEPFAKE_META_PATH = MODELS_DIR / "deepfake_meta.json"
HEMG_SHARDS_DIR = (
    PROJECT_ROOT
    / "backend"
    / "training"
    / "datasets"
    / "deepfake_combined"
    / "Hemg__deepfake-and-real-images"
)
V3_OOD_PARQUET = (
    PROJECT_ROOT
    / "backend"
    / "training"
    / "datasets"
    / "deepfake_v3"
    / "data"
    / "train-00000-of-00001.parquet"
)

SAMPLES_PER_CLASS = 300  # 600 unique balanced images (300 Real + 300 Deepfake)
BASE_REPO_ID = "prithivMLmods/Deep-Fake-Detector-v2-Model"
BASE_LICENSE = "apache-2.0"
MODEL_VERSION = "2.0.0-transfer"
DATASET_NAME = "Hemg/deepfake-and-real-images (600 Deduplicated Balanced Images)"
DATASET_SOURCE = "https://huggingface.co/datasets/Hemg/deepfake-and-real-images"


def _pil_from_cell(val: Any) -> tuple[Image.Image, bytes] | None:
    if isinstance(val, dict) and val.get("bytes"):
        raw = val["bytes"]
        img = Image.open(io.BytesIO(raw)).convert("RGB")
        return img, raw
    return None


def _extract_hf_label_names(table: pq.Table, label_col: str) -> list[str]:
    meta = table.schema.metadata or {}
    hf_raw = meta.get(b"huggingface")
    if not hf_raw:
        return []
    try:
        info = json.loads(hf_raw.decode("utf-8"))
        feat = info.get("info", {}).get("features", {}).get(label_col, {})
        names = feat.get("names")
        if isinstance(names, list):
            return [str(x) for x in names]
    except Exception:
        pass
    return []


def _map_label(raw_lbl: Any, label_names: list[str]) -> int | None:
    """Return 0 = Real photograph, 1 = Deepfake / AI-generated."""
    if label_names and isinstance(raw_lbl, int) and 0 <= raw_lbl < len(label_names):
        s = label_names[raw_lbl].lower()
        if any(k in s for k in ("real", "human", "authentic")):
            return 0
        if any(k in s for k in ("fake", "deepfake", "ai", "synthetic", "generated")):
            return 1
    if raw_lbl == 0:
        return 1
    if raw_lbl == 1:
        return 0
    return None


def _load_balanced_samples(shard_dir: Path) -> list[dict[str, Any]]:
    shards = sorted(shard_dir.rglob("*.parquet"))
    if not shards:
        raise FileNotFoundError(f"No parquet shards found under {shard_dir}")

    seen_hashes: set[str] = set()
    real_rows: list[dict[str, Any]] = []
    fake_rows: list[dict[str, Any]] = []
    rng = np.random.default_rng(42)

    for shard in shards:
        table = pq.read_table(shard)
        cols = table.column_names
        img_col = next((c for c in ("image", "img") if c in cols), None)
        lbl_col = next((c for c in ("label", "binary_label", "class") if c in cols), None)
        if not img_col or not lbl_col:
            continue
        label_names = _extract_hf_label_names(table, lbl_col)
        print(f"  [Dataset] Shard {shard.name}: rows={table.num_rows}, lbl={lbl_col}, names={label_names}")

        order = np.arange(table.num_rows)
        rng.shuffle(order)

        imgs = table[img_col]
        lbls = table[lbl_col]
        for idx in order:
            if len(real_rows) >= SAMPLES_PER_CLASS and len(fake_rows) >= SAMPLES_PER_CLASS:
                break
            y = _map_label(lbls[int(idx)].as_py(), label_names)
            if y is None:
                continue
            if y == 0 and len(real_rows) >= SAMPLES_PER_CLASS:
                continue
            if y == 1 and len(fake_rows) >= SAMPLES_PER_CLASS:
                continue
            try:
                parsed = _pil_from_cell(imgs[int(idx)].as_py())
                if parsed is None:
                    continue
                img, raw_bytes = parsed
                if min(img.size) < 64:
                    continue
                h = hashlib.sha256(raw_bytes).hexdigest()
                if h in seen_hashes:
                    continue
                seen_hashes.add(h)
                rec = {"image": img, "label": y, "hash": h}
                if y == 0:
                    real_rows.append(rec)
                else:
                    fake_rows.append(rec)
            except Exception:
                continue

    n = min(len(real_rows), len(fake_rows))
    balanced = real_rows[:n] + fake_rows[:n]
    print(f"[Deepfake Transfer] Collected {len(balanced)} SHA-256 deduplicated images ({n} Real, {n} Deepfake).")
    return balanced


def _extract_backbone_features(
    processor: Any,
    model: Any,
    records: list[dict[str, Any]],
    batch_size: int = 16,
) -> tuple[torch.Tensor, torch.Tensor]:
    """Extract frozen ViT / SigLIP pooled features and zero-shot logits on CPU."""
    model.to(torch.device("cpu"))
    model.eval()
    feats_list: list[torch.Tensor] = []
    logits_list: list[torch.Tensor] = []

    t0 = time.perf_counter()
    for i in range(0, len(records), batch_size):
        batch = records[i : i + batch_size]
        imgs = [r["image"] for r in batch]
        inputs = processor(images=imgs, return_tensors="pt")
        with torch.no_grad():
            if hasattr(model, "vit"):
                out = model.vit(pixel_values=inputs["pixel_values"])
                pooled = out.last_hidden_state[:, 0, :]
            elif hasattr(model, "vision_model"):
                out = model.vision_model(pixel_values=inputs["pixel_values"])
                pooled = out.pooler_output
            else:
                raise RuntimeError(f"Unsupported vision backbone architecture: {type(model).__name__}")
            logits = model.classifier(pooled)
        feats_list.append(pooled.cpu())
        logits_list.append(logits.cpu())
        done = min(i + batch_size, len(records))
        if done % 160 == 0 or done == len(records):
            print(f"  [Feature Extraction] {done}/{len(records)} images ({time.perf_counter() - t0:.1f}s)")

    return torch.cat(feats_list, dim=0), torch.cat(logits_list, dim=0)


def _probs_from_logits(logits: torch.Tensor, fake_idx: int) -> np.ndarray:
    return torch.softmax(logits, dim=-1).detach().cpu().numpy()[:, fake_idx]


def _compute_metrics(y_true: np.ndarray, y_proba: np.ndarray) -> dict[str, Any]:
    y_pred = (y_proba >= 0.5).astype(int)
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = [int(x) for x in cm.ravel()]
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    fnr = fn / (fn + tp) if (fn + tp) else 0.0
    pr_auc = float(average_precision_score(y_true, y_proba))

    uncertain_mask = (y_proba >= 0.40) & (y_proba <= 0.60)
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
            "uncertain_band": [0.40, 0.60],
            "uncertain_count": int(np.sum(uncertain_mask)),
            "prediction_coverage": round(coverage, 4),
            "decided_only_accuracy": round(decided_acc, 4),
            "uncertain_handling": (
                "Standard metrics are computed across 100% of independent test images at threshold 0.50; "
                "borderline [0.40, 0.60] predictions are surfaced as Uncertain and tracked via prediction_coverage."
            ),
        },
    }


def _train_linear_head(
    base_classifier: nn.Linear,
    X_train: torch.Tensor,
    y_train_binary: np.ndarray,
    X_val: torch.Tensor,
    y_val_binary: np.ndarray,
    fake_idx: int,
    real_idx: int,
    lr: float,
    weight_decay: float,
    epochs: int = 120,
    warm_start: bool = True,
) -> tuple[nn.Linear, dict[str, Any]]:
    torch.manual_seed(42)
    head = copy.deepcopy(base_classifier)
    if not warm_start:
        nn.init.xavier_uniform_(head.weight)
        nn.init.zeros_(head.bias)

    target_train = torch.tensor(
        [fake_idx if y == 1 else real_idx for y in y_train_binary],
        dtype=torch.long,
    )
    criterion = nn.CrossEntropyLoss()
    optimizer = torch.optim.AdamW(head.parameters(), lr=lr, weight_decay=weight_decay)
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=epochs)

    best_state = copy.deepcopy(head.state_dict())
    best_val_f1 = -1.0
    best_epoch = 0

    for ep in range(1, epochs + 1):
        head.train()
        optimizer.zero_grad()
        loss = criterion(head(X_train), target_train)
        loss.backward()
        optimizer.step()
        scheduler.step()

        if ep % 5 == 0 or ep == epochs:
            head.eval()
            with torch.no_grad():
                val_probs = _probs_from_logits(head(X_val), fake_idx)
            val_f1 = float(f1_score(y_val_binary, (val_probs >= 0.5).astype(int), zero_division=0))
            if val_f1 > best_val_f1:
                best_val_f1 = val_f1
                best_epoch = ep
                best_state = copy.deepcopy(head.state_dict())

    head.load_state_dict(best_state)
    head.eval()
    with torch.no_grad():
        tr_probs = _probs_from_logits(head(X_train), fake_idx)
        val_probs = _probs_from_logits(head(X_val), fake_idx)
    return head, {
        "train_acc": round(float(accuracy_score(y_train_binary, (tr_probs >= 0.5).astype(int))), 4),
        "val_acc": round(float(accuracy_score(y_val_binary, (val_probs >= 0.5).astype(int))), 4),
        "val_f1": round(float(f1_score(y_val_binary, (val_probs >= 0.5).astype(int), zero_division=0)), 4),
        "val_pr_auc": round(float(average_precision_score(y_val_binary, val_probs)), 4),
        "best_epoch": best_epoch,
    }


def main() -> dict[str, Any]:
    sys.stdout.reconfigure(line_buffering=True)
    database.init_db()

    if not BASE_MODEL_DIR.exists():
        raise FileNotFoundError(f"Base model not found at {BASE_MODEL_DIR}.")

    print(f"[Deepfake Transfer] Loading local Apache-2.0 ViT backbone: {BASE_REPO_ID} ...")
    processor = AutoImageProcessor.from_pretrained(str(BASE_MODEL_DIR), local_files_only=True)
    model = AutoModelForImageClassification.from_pretrained(str(BASE_MODEL_DIR), local_files_only=True)

    id2label = {int(k): str(v) for k, v in model.config.id2label.items()}
    fake_ids = [
        idx
        for idx, lbl in id2label.items()
        if any(tok in lbl.lower() for tok in ("fake", "deepfake", "ai", "synthetic", "generated"))
    ]
    fake_idx = fake_ids[0]
    real_idx = next(i for i in id2label if i != fake_idx)
    arch = (getattr(model.config, "architectures", None) or [model.config.model_type])[0]
    print(f"[Deepfake Transfer] Arch={arch}, id2label={id2label}, fake_idx={fake_idx}, real_idx={real_idx}")

    # 1. Load balanced deduplicated dataset
    records = _load_balanced_samples(HEMG_SHARDS_DIR)
    indices = np.arange(len(records))
    labels = np.array([r["label"] for r in records])

    # 2. Strict 70 / 15 / 15 stratified split BEFORE any training
    idx_train, idx_temp, y_train, y_temp = train_test_split(
        indices, labels, test_size=0.30, stratify=labels, random_state=42
    )
    idx_val, idx_test, y_val, y_test = train_test_split(
        idx_temp, y_temp, test_size=0.50, stratify=y_temp, random_state=42
    )
    print(f"[Deepfake Transfer] Splits -> Train: {len(idx_train)}, Val: {len(idx_val)}, Independent Test: {len(idx_test)}")

    # 3. Extract frozen ViT embeddings once on CPU
    print("[Deepfake Transfer] Extracting frozen 768-D ViT [CLS] embeddings on CPU ...")
    all_feats, zs_logits = _extract_backbone_features(processor, model, records, batch_size=16)
    X_train, X_val, X_test = all_feats[idx_train], all_feats[idx_val], all_feats[idx_test]

    # 4. Zero-shot baseline on Validation
    zs_val_probs = _probs_from_logits(zs_logits[idx_val], fake_idx)
    zs_val_acc = float(accuracy_score(y_val, (zs_val_probs >= 0.5).astype(int)))
    zs_val_f1 = float(f1_score(y_val, (zs_val_probs >= 0.5).astype(int), zero_division=0))
    zs_val_prauc = float(average_precision_score(y_val, zs_val_probs))
    print(
        f"  [Val Baseline] Zero-Shot Pretrained ViT         | ValAcc: {zs_val_acc:.4f} "
        f"| ValF1: {zs_val_f1:.4f} | PR-AUC: {zs_val_prauc:.4f}"
    )

    best_name = "Zero-Shot Pretrained ViT"
    best_head = copy.deepcopy(model.classifier)
    best_val_f1 = zs_val_f1
    comparison: list[dict[str, Any]] = [
        {
            "config": best_name,
            "train_acc": None,
            "val_acc": round(zs_val_acc, 4),
            "val_f1": round(zs_val_f1, 4),
            "val_pr_auc": round(zs_val_prauc, 4),
        }
    ]

    # 5. Compare PyTorch Transfer Learning heads strictly on Validation
    candidates = [
        ("Transfer Head Warm-Start (lr=1e-3, wd=1e-2)", 1e-3, 1e-2, True),
        ("Transfer Head Warm-Start (lr=3e-3, wd=1e-2)", 3e-3, 1e-2, True),
        ("Transfer Head Warm-Start (lr=5e-3, wd=5e-2)", 5e-3, 5e-2, True),
        ("Transfer Head Warm-Start (lr=1e-2, wd=1e-1)", 1e-2, 1e-1, True),
        ("Transfer Head Fresh Linear (lr=5e-3, wd=5e-2)", 5e-3, 5e-2, False),
    ]
    for cname, lr, wd, warm in candidates:
        head, stats = _train_linear_head(
            model.classifier,
            X_train,
            y_train,
            X_val,
            y_val,
            fake_idx=fake_idx,
            real_idx=real_idx,
            lr=lr,
            weight_decay=wd,
            epochs=120,
            warm_start=warm,
        )
        print(
            f"  [Val Candidate] {cname:44s} | TrainAcc: {stats['train_acc']:.4f} "
            f"| ValAcc: {stats['val_acc']:.4f} | ValF1: {stats['val_f1']:.4f} "
            f"| PR-AUC: {stats['val_pr_auc']:.4f} (ep {stats['best_epoch']})"
        )
        comparison.append({"config": cname, **stats})
        if stats["val_f1"] > best_val_f1:
            best_val_f1 = stats["val_f1"]
            best_name = cname
            best_head = head

    print(f"\n[Deepfake Transfer] Selected best model on Validation: {best_name} (Val F1={best_val_f1:.4f})")

    # 6. Single-pass Independent Test Evaluation
    zs_test_metrics = _compute_metrics(y_test, _probs_from_logits(zs_logits[idx_test], fake_idx))
    print(
        f"[Deepfake Transfer] Zero-Shot on Independent Test ({len(idx_test)} images) -> "
        f"Acc: {zs_test_metrics['accuracy']*100:.2f}%, F1: {zs_test_metrics['f1_score']*100:.2f}%"
    )

    best_head.eval()
    with torch.no_grad():
        test_probs = _probs_from_logits(best_head(X_test), fake_idx)
    test_metrics = _compute_metrics(y_test, test_probs)
    print(
        f"[Deepfake Transfer] Selected Model on Independent Test ({len(idx_test)} unseen images) -> "
        f"Accuracy: {test_metrics['accuracy']*100:.2f}%, "
        f"Precision: {test_metrics['precision']*100:.2f}%, "
        f"Recall: {test_metrics['recall']*100:.2f}%, "
        f"F1: {test_metrics['f1_score']*100:.2f}%, "
        f"PR-AUC: {test_metrics['pr_auc']*100:.2f}%, "
        f"FPR: {test_metrics['false_positive_rate']*100:.2f}%, "
        f"FNR: {test_metrics['false_negative_rate']*100:.2f}%, "
        f"Coverage: {test_metrics['confusion_matrix']['prediction_coverage']*100:.2f}%"
    )
    print(f"[Deepfake Transfer] Confusion Matrix: {test_metrics['confusion_matrix']['matrix']}")

    # 7. Cross-dataset OOD Check on 9 unique unseen saakshigupta/deepfake-detection-dataset-v3 portraits
    model.classifier.load_state_dict(best_head.state_dict())
    model.eval()
    ood_summary: dict[str, Any] | None = None
    if V3_OOD_PARQUET.exists():
        v3_tbl = pq.read_table(V3_OOD_PARQUET)
        v3_seen: set[str] = set()
        v3_recs: list[dict[str, Any]] = []
        for cell, lbl in zip(v3_tbl["image"].to_pylist(), v3_tbl["label"].to_pylist()):
            parsed = _pil_from_cell(cell)
            if parsed is None:
                continue
            img, raw_b = parsed
            h = hashlib.sha256(raw_b).hexdigest()
            if h in v3_seen:
                continue
            v3_seen.add(h)
            v3_recs.append({"image": img, "label": 1 if lbl == 0 else 0, "path": cell.get("path")})
        _, v3_logits = _extract_backbone_features(processor, model, v3_recs, batch_size=9)
        v3_probs = _probs_from_logits(v3_logits, fake_idx)
        v3_y = np.array([r["label"] for r in v3_recs])
        v3_pred = (v3_probs >= 0.5).astype(int)
        ood_summary = {
            "dataset": "saakshigupta/deepfake-detection-dataset-v3 (9 unique OOD portraits)",
            "correct": int(np.sum(v3_pred == v3_y)),
            "total": int(len(v3_y)),
            "accuracy": round(float(accuracy_score(v3_y, v3_pred)), 4),
        }
        print(f"[Deepfake Transfer] Cross-Dataset OOD Check (deepfake_v3 9 unique): {ood_summary}")
        test_metrics["confusion_matrix"]["ood_v3_check"] = ood_summary

    # 8. Enforce >= 88% accuracy quality gate before overwriting production model
    if test_metrics["accuracy"] < 0.88:
        raise RuntimeError(
            f"Quality gate failed: test accuracy {test_metrics['accuracy']*100:.2f}% is below 88% target."
        )

    updated_model_name = f"{BASE_REPO_ID} (ViT Transfer-Learned)"
    DEEPFAKE_MODEL_DIR.mkdir(parents=True, exist_ok=True)
    model.save_pretrained(str(DEEPFAKE_MODEL_DIR))
    processor.save_pretrained(str(DEEPFAKE_MODEL_DIR))

    updated_meta = {
        "model_name": updated_model_name,
        "model_version": MODEL_VERSION,
        "base_model": BASE_REPO_ID,
        "source_url": f"https://huggingface.co/{BASE_REPO_ID}",
        "license": BASE_LICENSE,
        "architecture": str(arch),
        "id2label": {str(k): v for k, v in id2label.items()},
        "ai_label_ids": [fake_idx],
        "transfer_learning_head": best_name,
        "evaluation_dataset": DATASET_NAME,
        "evaluation_dataset_source": DATASET_SOURCE,
        "validation_comparison": comparison,
        "zero_shot_test_accuracy": zs_test_metrics["accuracy"],
        "transfer_test_accuracy": test_metrics["accuracy"],
        "ood_v3_check": ood_summary,
        "cpu_compatible": True,
    }
    DEEPFAKE_META_PATH.write_text(json.dumps(updated_meta, indent=2), encoding="utf-8")
    print(f"[Deepfake Transfer] Saved verified >=88% model offline to {DEEPFAKE_MODEL_DIR}")

    database.save_model_metric(
        module_type="deepfake",
        model_name=updated_model_name,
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
    print("[Deepfake Transfer] Saved evaluation metrics to SQLite model_metrics table.")
    return test_metrics


if __name__ == "__main__":
    main()
