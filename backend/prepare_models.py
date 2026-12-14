"""
Docker Build-Time Model Preparation Script for CyberSentinel AI.

Runs ONLY during `docker build` (never at server startup and never retrains models):
1. Verifies that the three trained Scikit-learn Joblib artifacts committed in
   backend/models/ are present:
   - phishing_model.joblib
   - url_model.joblib
   - email_spam_model.joblib
2. Downloads the verified pre-trained Real-vs-AI image classification backbone
   (`Ateeqq/ai-vs-human-image-detector`, revision `60e824069169`, Apache-2.0) into
   `backend/models/deepfake_model/` if not already cached locally, so container
   runtime inference runs 100% offline from disk with zero external API calls.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from transformers import AutoImageProcessor, AutoModelForImageClassification

PROJECT_ROOT = Path(__file__).resolve().parents[1]
MODELS_DIR = PROJECT_ROOT / "backend" / "models"
DEEPFAKE_MODEL_DIR = MODELS_DIR / "deepfake_model"
DEEPFAKE_META_PATH = MODELS_DIR / "deepfake_meta.json"

PINNED_REPO_ID = "Ateeqq/ai-vs-human-image-detector"
PINNED_REVISION = "60e824069169"


def main() -> None:
    required_joblib = [
        MODELS_DIR / "phishing_model.joblib",
        MODELS_DIR / "url_model.joblib",
        MODELS_DIR / "email_spam_model.joblib",
    ]
    missing = [str(p) for p in required_joblib if not p.exists()]
    if missing:
        print(f"[prepare_models] ERROR: Missing trained Joblib models: {missing}", file=sys.stderr)
        sys.exit(1)
    print("[prepare_models] Verified all trained Joblib models are present.")

    safetensors_path = DEEPFAKE_MODEL_DIR / "model.safetensors"
    if safetensors_path.exists() and (DEEPFAKE_MODEL_DIR / "config.json").exists():
        print(f"[prepare_models] Deepfake model already present at {DEEPFAKE_MODEL_DIR}; skipping download.")
        return

    print(f"[prepare_models] Downloading verified {PINNED_REPO_ID}@{PINNED_REVISION} for offline cloud inference ...")
    DEEPFAKE_MODEL_DIR.mkdir(parents=True, exist_ok=True)
    processor = AutoImageProcessor.from_pretrained(PINNED_REPO_ID, revision=PINNED_REVISION)
    model = AutoModelForImageClassification.from_pretrained(PINNED_REPO_ID, revision=PINNED_REVISION)
    processor.save_pretrained(str(DEEPFAKE_MODEL_DIR))
    model.save_pretrained(str(DEEPFAKE_MODEL_DIR))

    if not DEEPFAKE_META_PATH.exists():
        meta = {
            "model_name": PINNED_REPO_ID,
            "model_version": PINNED_REVISION,
            "source_url": f"https://huggingface.co/{PINNED_REPO_ID}",
            "license": "apache-2.0",
            "architecture": "SiglipForImageClassification",
            "id2label": {"0": "ai", "1": "hum"},
            "ai_label_ids": [0],
            "evaluation_dataset": "Parveshiiii/AI-vs-Real (Balanced Photographic Test Set)",
            "evaluation_dataset_source": "https://huggingface.co/datasets/Parveshiiii/AI-vs-Real",
            "cpu_compatible": True,
        }
        DEEPFAKE_META_PATH.write_text(json.dumps(meta, indent=2), encoding="utf-8")

    print(f"[prepare_models] Saved {PINNED_REPO_ID} cleanly to {DEEPFAKE_MODEL_DIR}.")


if __name__ == "__main__":
    main()
