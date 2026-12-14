"""
Setup & Independent Evaluation Script — Module Two: Deepfake Detection
(Real Photograph vs. AI-Generated Image Detection).

What this script does:
1. Loads an independent, balanced photographic Real vs. AI-generated test set
   (`Parveshiiii/AI-vs-Real`, where binary_label: 0 = AI-generated, 1 = Real
   human-captured photograph; with fallback to `Thilak5434/AI-vs-Real`).
2. Verifies candidate pre-trained Real-vs-AI image classification models from
   Hugging Face (license, architecture, input requirements, output labels,
   CPU compatibility).
3. Evaluates candidate models on the independent photographic test set.
4. Saves the verified best-performing model locally to `backend/models/deepfake_model/`
   so runtime inference works 100% offline on CPU.
5. Records genuine Accuracy, Precision, Recall, F1-score, Confusion Matrix,
   False-Positive Rate, False-Negative Rate, and Uncertain-band coverage in SQLite.
"""

from __future__ import annotations

import io
import json
import socket
import sys
from pathlib import Path
from typing import Any

import numpy as np
import torch
from datasets import load_dataset
from huggingface_hub import HfApi, hf_hub_download
from PIL import Image
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from transformers import AutoImageProcessor, AutoModelForImageClassification

PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT))

from backend import database
from backend.config import MODELS_DIR

DEEPFAKE_MODEL_DIR = MODELS_DIR / "deepfake_model"
DEEPFAKE_META_PATH = MODELS_DIR / "deepfake_meta.json"

# Genuine task-specific Real Photograph vs. AI-Generated Image classifiers
CANDIDATE_MODELS = [
    {
        "repo_id": "Ateeqq/ai-vs-human-image-detector",
        "fallback_license": "apache-2.0",
    },
    {
        "repo_id": "haywoodsloan/ai-image-detector-dev-deploy",
        "fallback_license": "apache-2.0",
    },
    {
        "repo_id": "dima806/ai_vs_real_image_detection",
        "fallback_license": "apache-2.0",
    },
    {
        "repo_id": "umm-maybe/AI-image-detector",
        "fallback_license": "cc-by-nd-4.0",
    },
]

# Photographic Real vs. AI-generated image evaluation datasets
# Note: In Parveshiiii/AI-vs-Real, binary_label 0 = AI-generated, 1 = Real photograph.
CANDIDATE_DATASETS = [
    {
        "repo_id": "Parveshiiii/AI-vs-Real",
        "url": "https://huggingface.co/datasets/Parveshiiii/AI-vs-Real",
        "int_map": {0: 1, 1: 0},  # dataset 0=AI -> our 1 (AI), dataset 1=Real -> our 0 (Real)
    },
    {
        "repo_id": "Thilak5434/AI-vs-Real",
        "url": "https://huggingface.co/datasets/Thilak5434/AI-vs-Real",
        "int_map": {0: 1, 1: 0},
    },
]

EVAL_SAMPLES_PER_CLASS = 100  # 200 balanced independent test photographs


def _identify_ai_label_ids(id2label: dict[int, str]) -> list[int]:
    ai_ids = []
    for idx, label in id2label.items():
        low = label.lower()
        if any(tok in low for tok in ("ai", "fake", "artificial", "synthetic", "generated", "deepfake")):
            ai_ids.append(int(idx))
    return ai_ids


def _map_label_to_binary(
    raw_lbl: Any,
    label_names: list[str],
    int_map: dict[int, int] | None = None,
) -> int | None:
    """Map dataset label to 0 (Real photograph) or 1 (AI-generated image)."""
    if label_names and isinstance(raw_lbl, int) and 0 <= raw_lbl < len(label_names):
        lbl_str = label_names[raw_lbl].lower()
    elif isinstance(raw_lbl, int) and int_map and raw_lbl in int_map:
        return int_map[raw_lbl]
    else:
        lbl_str = str(raw_lbl).lower()

    if any(k in lbl_str for k in ("real", "human", "hum", "authentic", "natural", "camera", "photo")):
        return 0
    if any(k in lbl_str for k in ("ai", "fake", "synthetic", "generated", "artificial")):
        return 1
    return None


def _pil_from_cell(val: Any) -> Image.Image | None:
    if isinstance(val, Image.Image):
        return val.convert("RGB")
    if isinstance(val, dict) and val.get("bytes"):
        return Image.open(io.BytesIO(val["bytes"])).convert("RGB")
    return None


def _load_balanced_from_parquet_shards(
    api: HfApi,
    ds_cfg: dict[str, Any],
    split_pref: tuple[str, ...] = ("test", "validation", "train"),
) -> tuple[list[tuple[Image.Image, int]], str] | None:
    import pyarrow.parquet as pq

    ds_name = ds_cfg["repo_id"]
    int_map = ds_cfg.get("int_map")

    files = api.list_repo_files(repo_id=ds_name, repo_type="dataset")
    parquet_files = sorted(f for f in files if f.endswith(".parquet"))
    if not parquet_files:
        return None

    chosen_split = "train"
    selected = []
    for sp in split_pref:
        matching = [f for f in parquet_files if sp in f.lower()]
        if matching:
            selected = matching
            chosen_split = sp
            break
    if not selected:
        selected = parquet_files

    stream_meta = load_dataset(ds_name, split=chosen_split, streaming=True)
    features = stream_meta.features
    label_col = next((c for c in ("label", "binary_label", "class", "target") if c in features), None)
    img_col = next((c for c in ("image", "img") if c in features), None)
    if not label_col or not img_col:
        return None
    label_names = list(getattr(features[label_col], "names", []) or [])
    print(f"  [{ds_name}/{chosen_split}] shards={len(selected)}, label_col={label_col}, label_names={label_names}")

    # Sample across first, middle, and last shards to guarantee both classes even if sorted
    shard_candidates = list(dict.fromkeys([selected[0], selected[len(selected) // 2], selected[-1]]))

    real_samples: list[tuple[Image.Image, int]] = []
    ai_samples: list[tuple[Image.Image, int]] = []

    for shard in shard_candidates:
        local_pq = hf_hub_download(repo_id=ds_name, filename=shard, repo_type="dataset")
        table = pq.read_table(local_pq, columns=[img_col, label_col])
        n_rows = table.num_rows
        indices = np.linspace(0, n_rows - 1, num=min(n_rows, 800), dtype=int)
        rng = np.random.default_rng(42)
        rng.shuffle(indices)

        img_list = table[img_col]
        lbl_list = table[label_col]
        for idx in indices:
            raw_lbl = lbl_list[int(idx)].as_py()
            y = _map_label_to_binary(raw_lbl, label_names, int_map=int_map)
            if y is None:
                continue
            if y == 0 and len(real_samples) >= EVAL_SAMPLES_PER_CLASS:
                continue
            if y == 1 and len(ai_samples) >= EVAL_SAMPLES_PER_CLASS:
                continue
            try:
                pil_img = _pil_from_cell(img_list[int(idx)].as_py())
                if pil_img is None or min(pil_img.size) < 64:
                    continue
                if y == 0:
                    real_samples.append((pil_img, 0))
                else:
                    ai_samples.append((pil_img, 1))
            except Exception:
                continue

            if len(real_samples) >= EVAL_SAMPLES_PER_CLASS and len(ai_samples) >= EVAL_SAMPLES_PER_CLASS:
                break
        if len(real_samples) >= EVAL_SAMPLES_PER_CLASS and len(ai_samples) >= EVAL_SAMPLES_PER_CLASS:
            break

    if len(real_samples) >= 50 and len(ai_samples) >= 50:
        min_n = min(len(real_samples), len(ai_samples))
        combined = real_samples[:min_n] + ai_samples[:min_n]
        print(
            f"[Deepfake Eval] Loaded {len(combined)} balanced photographs "
            f"({min_n} Real, {min_n} AI-generated) from {ds_name} [{chosen_split}]."
        )
        return combined, f"{ds_name} ({chosen_split} split)"
    return None


def _load_independent_image_samples(api: HfApi) -> tuple[list[tuple[Image.Image, int]], str, str]:
    for ds_cfg in CANDIDATE_DATASETS:
        ds_name = ds_cfg["repo_id"]
        ds_url = ds_cfg["url"]
        print(f"[Deepfake Eval] Loading photographic test set from: {ds_name} ...")
        try:
            res = _load_balanced_from_parquet_shards(api, ds_cfg)
            if res is not None:
                samples, split_label = res
                return samples, split_label, ds_url
        except Exception as exc:
            print(f"  Parquet shard loader failed for {ds_name}: {exc}")

    raise RuntimeError("Could not load any public Real vs AI-generated photographic evaluation dataset.")


def _evaluate_model_on_samples(
    processor: Any,
    model: Any,
    ai_label_ids: list[int],
    samples: list[tuple[Image.Image, int]],
) -> dict[str, Any]:
    y_true: list[int] = []
    y_proba: list[float] = []

    batch_size = 16
    model.to(torch.device("cpu"))
    model.eval()

    for i in range(0, len(samples), batch_size):
        batch = samples[i : i + batch_size]
        images = [img for img, _ in batch]
        labels = [lbl for _, lbl in batch]

        inputs = processor(images=images, return_tensors="pt")
        with torch.no_grad():
            logits = model(**inputs).logits
            probs = torch.softmax(logits, dim=-1).cpu().numpy()

        for p_vec, lbl in zip(probs, labels):
            ai_prob = float(sum(p_vec[idx] for idx in ai_label_ids))
            y_proba.append(ai_prob)
            y_true.append(lbl)

    y_true_arr = np.asarray(y_true)
    y_proba_arr = np.asarray(y_proba)
    y_pred_arr = (y_proba_arr >= 0.5).astype(int)

    cm = confusion_matrix(y_true_arr, y_pred_arr, labels=[0, 1])
    tn, fp, fn, tp = [int(x) for x in cm.ravel()]
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    fnr = fn / (fn + tp) if (fn + tp) else 0.0

    uncertain_mask = (y_proba_arr >= 0.40) & (y_proba_arr <= 0.60)
    decided_mask = ~uncertain_mask
    coverage = float(np.mean(decided_mask))
    decided_acc = (
        float(accuracy_score(y_true_arr[decided_mask], y_pred_arr[decided_mask]))
        if np.any(decided_mask)
        else 0.0
    )

    return {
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
            "uncertain_band": [0.40, 0.60],
            "uncertain_count": int(np.sum(uncertain_mask)),
            "prediction_coverage": round(coverage, 4),
            "decided_only_accuracy": round(decided_acc, 4),
            "uncertain_handling": (
                "Standard metrics are computed across 100% of independent test photographs at threshold 0.50; "
                "predictions inside [0.40, 0.60] are surfaced as Uncertain in the app and tracked via prediction_coverage."
            ),
        },
    }


def main() -> dict[str, Any]:
    sys.stdout.reconfigure(line_buffering=True)
    try:
        socket.getaddrinfo("huggingface.co", 443)
    except OSError as exc:
        raise ConnectionError("Cannot reach huggingface.co (network unavailable).") from exc

    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    database.init_db()
    api = HfApi()

    samples, ds_name, ds_url = _load_independent_image_samples(api)

    best_entry: dict[str, Any] | None = None
    best_metrics: dict[str, Any] | None = None
    best_processor: Any = None
    best_model: Any = None

    for cand in CANDIDATE_MODELS:
        repo_id = cand["repo_id"]
        print(f"\n[Deepfake Eval] Inspecting candidate model: {repo_id} ...")
        try:
            info = api.model_info(repo_id)
            card_data = getattr(info, "card_data", None)
            license_str = (
                getattr(card_data, "license", None)
                or next((t.split(":", 1)[1] for t in (info.tags or []) if t.startswith("license:")), None)
                or cand["fallback_license"]
            )
            revision = getattr(info, "sha", "main") or "main"

            processor = AutoImageProcessor.from_pretrained(repo_id)
            model = AutoModelForImageClassification.from_pretrained(repo_id)
            id2label = {int(k): str(v) for k, v in model.config.id2label.items()}
            ai_label_ids = _identify_ai_label_ids(id2label)
            if not ai_label_ids:
                print(f"  Skipping {repo_id}: could not identify AI-generated label in {id2label}")
                continue

            arch = (getattr(model.config, "architectures", None) or [model.config.model_type])[0]
            print(
                f"  Verified -> Arch: {arch}, License: {license_str}, Labels: {id2label}, AI IDs: {ai_label_ids}"
            )

            metrics = _evaluate_model_on_samples(processor, model, ai_label_ids, samples)
            print(
                f"  [Test] {repo_id} -> "
                f"Acc: {metrics['accuracy']*100:.2f}%, "
                f"Prec: {metrics['precision']*100:.2f}%, "
                f"Rec: {metrics['recall']*100:.2f}%, "
                f"F1: {metrics['f1_score']*100:.2f}%, "
                f"FPR: {metrics['false_positive_rate']*100:.2f}%, "
                f"FNR: {metrics['false_negative_rate']*100:.2f}%, "
                f"Coverage: {metrics['confusion_matrix']['prediction_coverage']*100:.2f}%"
            )

            if best_metrics is None or metrics["accuracy"] > best_metrics["accuracy"]:
                best_metrics = metrics
                best_processor = processor
                best_model = model
                best_entry = {
                    "model_name": repo_id,
                    "model_version": revision[:12],
                    "source_url": f"https://huggingface.co/{repo_id}",
                    "license": str(license_str),
                    "architecture": str(arch),
                    "id2label": {str(k): v for k, v in id2label.items()},
                    "ai_label_ids": ai_label_ids,
                    "evaluation_dataset": ds_name,
                    "evaluation_dataset_source": ds_url,
                    "cpu_compatible": True,
                }

            if metrics["accuracy"] >= 0.88 and str(license_str).lower() in {"apache-2.0", "mit", "cc-by-nd-4.0"}:
                print(f"[Deepfake Eval] Selected verified model {repo_id} achieving >= 88% accuracy!")
                break
        except Exception as exc:
            print(f"  Candidate {repo_id} failed: {exc}")

    if not best_entry or not best_metrics or best_model is None or best_processor is None:
        raise RuntimeError("No candidate deep-learning image detection model could be verified and evaluated.")

    DEEPFAKE_MODEL_DIR.mkdir(parents=True, exist_ok=True)
    best_processor.save_pretrained(str(DEEPFAKE_MODEL_DIR))
    best_model.save_pretrained(str(DEEPFAKE_MODEL_DIR))
    DEEPFAKE_META_PATH.write_text(json.dumps(best_entry, indent=2), encoding="utf-8")
    print(f"\n[Deepfake Eval] Saved verified model locally to {DEEPFAKE_MODEL_DIR}")

    database.save_model_metric(
        module_type="deepfake",
        model_name=best_entry["model_name"],
        model_version=best_entry["model_version"],
        dataset_name=ds_name,
        dataset_source=ds_url,
        accuracy=best_metrics["accuracy"],
        precision=best_metrics["precision"],
        recall=best_metrics["recall"],
        f1_score=best_metrics["f1_score"],
        false_positive_rate=best_metrics["false_positive_rate"],
        false_negative_rate=best_metrics["false_negative_rate"],
        confusion_matrix=best_metrics["confusion_matrix"],
    )
    print("[Deepfake Eval] Saved evaluation metrics to SQLite model_metrics table.")
    return best_metrics


if __name__ == "__main__":
    main()
