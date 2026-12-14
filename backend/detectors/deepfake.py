"""
Module Two: Deepfake Detection (Real Photograph vs. AI-Generated Image Detection).

Scope:
- Image-based authenticity classification (Real vs. AI-generated images).
- Uses a genuine pre-trained deep-learning model loaded locally from
  backend/models/deepfake_model/ (CPU-compatible, offline after setup).
- Extracts genuine EXIF, ICC profile, XMP metadata (displaying "Unavailable"
  when absent, and excluding GPS coordinates from ordinary reports).
- Runs lightweight supporting forensic observations (JPEG ELA, noise statistics,
  pixel intensity distribution, RGB channel stats, Sobel texture, 2D FFT
  frequency-domain ratio, JPEG compression info, SHA-256 hash).

Policy:
- Classification is driven by the pre-trained deep-learning model, NEVER by
  filename, file size, missing metadata, or ELA alone.
- Forensic features are clearly presented as supporting observations only.
"""

from __future__ import annotations

import io
import json
import re
import threading
import time
from pathlib import Path
from typing import Any, Optional

import cv2
import numpy as np
import torch
from PIL import ExifTags, Image
from transformers import AutoImageProcessor, AutoModelForImageClassification

from backend.config import HF_OFFLINE_MODE, MAX_IMAGE_PIXELS, MODELS_DIR, TORCH_NUM_THREADS
from backend.detectors.common import clamp_risk_score, classify_risk_level
from backend.security import compute_sha256

Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS

DEEPFAKE_MODEL_DIR: Path = MODELS_DIR / "deepfake_model"
DEEPFAKE_META_PATH: Path = MODELS_DIR / "deepfake_meta.json"

_model_lock = threading.Lock()
_cached_processor: Any = None
_cached_model: Any = None
_cached_meta: Optional[dict[str, Any]] = None

# Standard EXIF tag IDs mapped to readable names
_EXIF_TAGS = ExifTags.TAGS
_GPS_TAG_ID = 34853  # Explicitly excluded from ordinary reports for user privacy

_ORIENTATION_LABELS = {
    1: "Horizontal (normal)",
    2: "Mirrored horizontal",
    3: "Rotated 180 degrees",
    4: "Mirrored vertical",
    5: "Mirrored horizontal and rotated 270 CW",
    6: "Rotated 90 CW",
    7: "Mirrored horizontal and rotated 90 CW",
    8: "Rotated 270 CW",
}

_COMPRESSION_LABELS = {
    1: "Uncompressed",
    6: "JPEG compression",
    7: "JPEG (new-style)",
}


def load_deepfake_model(force_reload: bool = False) -> tuple[Any, Any, dict[str, Any]]:
    """Load the pre-trained real-vs-AI image classification model once on CPU."""
    global _cached_processor, _cached_model, _cached_meta
    with _model_lock:
        if (
            _cached_model is not None
            and _cached_processor is not None
            and _cached_meta is not None
            and not force_reload
        ):
            return _cached_processor, _cached_model, _cached_meta

        if not DEEPFAKE_MODEL_DIR.exists() or not DEEPFAKE_META_PATH.exists():
            raise FileNotFoundError(
                f"Pre-trained deepfake image model not found in {DEEPFAKE_MODEL_DIR}. "
                "Run backend/training/evaluate_deepfake.py first to download and verify the model."
            )

        torch.set_num_threads(TORCH_NUM_THREADS)
        meta = json.loads(DEEPFAKE_META_PATH.read_text(encoding="utf-8"))
        processor = AutoImageProcessor.from_pretrained(
            str(DEEPFAKE_MODEL_DIR),
            local_files_only=HF_OFFLINE_MODE,
        )
        model = AutoModelForImageClassification.from_pretrained(
            str(DEEPFAKE_MODEL_DIR),
            local_files_only=HF_OFFLINE_MODE,
        )
        model.to(torch.device("cpu"))
        model.eval()

        _cached_processor = processor
        _cached_model = model
        _cached_meta = meta
        return processor, model, meta


def get_deepfake_model_status() -> dict[str, Any]:
    """Return readiness and metadata for the deepfake detection model."""
    if not DEEPFAKE_MODEL_DIR.exists() or not DEEPFAKE_META_PATH.exists():
        return {
            "module": "deepfake",
            "ready": False,
            "model_name": None,
            "model_version": None,
            "error": "Pre-trained model not prepared locally yet.",
        }
    try:
        meta = json.loads(DEEPFAKE_META_PATH.read_text(encoding="utf-8"))
        return {
            "module": "deepfake",
            "ready": True,
            "model_name": meta.get("model_name", "Pre-trained AI Image Detector"),
            "model_version": meta.get("model_version", "1.0.0"),
            "license": meta.get("license", "Unavailable"),
            "architecture": meta.get("architecture", "Unavailable"),
            "dataset_name": meta.get("evaluation_dataset", "Unavailable"),
        }
    except Exception as exc:
        return {
            "module": "deepfake",
            "ready": False,
            "model_name": None,
            "model_version": None,
            "error": str(exc),
        }


def _format_exif_value(val: Any) -> str:
    if val is None:
        return "Unavailable"
    if isinstance(val, bytes):
        try:
            decoded = val.decode("utf-8", errors="ignore").strip("\x00 ").strip()
            return decoded if decoded else "Unavailable"
        except Exception:
            return "Unavailable"
    if hasattr(val, "numerator") and hasattr(val, "denominator"):
        try:
            if val.denominator == 0:
                return "Unavailable"
            if val.numerator < val.denominator and val.numerator == 1:
                return f"1/{val.denominator}"
            return str(round(float(val), 4))
        except Exception:
            return str(val)
    if isinstance(val, tuple):
        if len(val) == 2 and all(isinstance(x, (int, float)) for x in val) and val[1] != 0:
            return str(round(val[0] / val[1], 4))
        return ", ".join(str(x) for x in val[:4])
    text = str(val).strip("\x00 ").strip()
    return text if text else "Unavailable"


def _extract_xmp_summary(img: Image.Image, raw_bytes: bytes) -> dict[str, str]:
    """Extract lightweight XMP metadata summary if embedded in the image."""
    xmp_text = ""
    raw_xmp = img.info.get("XML:com.adobe.xmp") or img.info.get("xmp")
    if isinstance(raw_xmp, bytes):
        xmp_text = raw_xmp.decode("utf-8", errors="ignore")
    elif isinstance(raw_xmp, str):
        xmp_text = raw_xmp
    else:
        start = raw_bytes.find(b"<x:xmpmeta")
        end = raw_bytes.find(b"</x:xmpmeta>")
        if start != -1 and end != -1 and end > start and (end - start) < 200_000:
            xmp_text = raw_bytes[start : end + 12].decode("utf-8", errors="ignore")

    if not xmp_text:
        return {"present": "Unavailable", "creator_tool": "Unavailable"}

    creator = "Unavailable"
    for pat in (
        r'xmp:CreatorTool="([^"]+)"',
        r"<xmp:CreatorTool>([^<]+)</xmp:CreatorTool>",
        r'tiff:Software="([^"]+)"',
    ):
        m = re.search(pat, xmp_text)
        if m and m.group(1).strip():
            creator = m.group(1).strip()[:120]
            break

    return {"present": "Available", "creator_tool": creator}


def _extract_icc_summary(img: Image.Image) -> str:
    """Detect whether an ICC color profile is embedded and report its size/name."""
    icc_bytes = img.info.get("icc_profile")
    if not icc_bytes:
        return "Unavailable"
    # Extract readable ASCII descriptor if present, otherwise report byte length
    desc_matches = re.findall(rb"[A-Za-z0-9 _.-]{5,48}", icc_bytes[:512])
    label = ""
    for m in desc_matches:
        s = m.decode("ascii", errors="ignore").strip()
        if any(k in s.lower() for k in ("srgb", "display p3", "adobe", "icc", "rgb", "cmyk", "gray")):
            label = s
            break
    if label:
        return f"Present ({label}, {len(icc_bytes)} bytes)"
    return f"Present ({len(icc_bytes)} bytes)"


def extract_image_metadata(img: Image.Image, raw_bytes: bytes) -> dict[str, Any]:
    """
    Extract genuine image metadata (EXIF, ICC, XMP, dimensions, format, size).
    Displays 'Unavailable' when metadata is absent and excludes GPS coordinates.
    """
    width, height = img.size
    fmt = (img.format or "Unavailable").upper()

    exif_map: dict[str, Any] = {}
    gps_stripped = False
    try:
        exif_obj = img.getexif()
        if exif_obj:
            for tag_id, val in exif_obj.items():
                if tag_id == _GPS_TAG_ID:
                    gps_stripped = True
                    continue
                tag_name = _EXIF_TAGS.get(tag_id, str(tag_id))
                exif_map[tag_name] = val
            # Also inspect Exif SubIFD (0x8769) where ISO, ExposureTime, FNumber, FocalLength often live
            try:
                sub_ifd = exif_obj.get_ifd(0x8769)
                for tag_id, val in sub_ifd.items():
                    if tag_id == _GPS_TAG_ID:
                        gps_stripped = True
                        continue
                    tag_name = _EXIF_TAGS.get(tag_id, str(tag_id))
                    exif_map.setdefault(tag_name, val)
            except Exception:
                pass
    except Exception:
        pass

    orientation_val = exif_map.get("Orientation")
    orientation_str = (
        _ORIENTATION_LABELS.get(int(orientation_val), str(orientation_val))
        if isinstance(orientation_val, int)
        else _format_exif_value(orientation_val)
    )

    compression_val = exif_map.get("Compression")
    if isinstance(compression_val, int):
        compression_str = _COMPRESSION_LABELS.get(compression_val, f"Code {compression_val}")
    elif fmt == "JPEG":
        compression_str = "JPEG lossy compression"
    elif fmt == "PNG":
        compression_str = "PNG lossless DEFLATE compression"
    else:
        compression_str = "Unavailable"

    iso_val = exif_map.get("ISOSpeedRatings") or exif_map.get("PhotographicSensitivity")
    exposure_val = exif_map.get("ExposureTime")
    aperture_val = exif_map.get("FNumber") or exif_map.get("ApertureValue")
    focal_val = exif_map.get("FocalLength")

    xmp_info = _extract_xmp_summary(img, raw_bytes)
    icc_summary = _extract_icc_summary(img)

    return {
        "image_format": fmt,
        "image_dimensions": f"{width} x {height} px",
        "width": width,
        "height": height,
        "color_mode": img.mode or "Unavailable",
        "file_size_bytes": len(raw_bytes),
        "exif_present": bool(exif_map),
        "camera_manufacturer": _format_exif_value(exif_map.get("Make")),
        "camera_model": _format_exif_value(exif_map.get("Model")),
        "capture_date_time": _format_exif_value(
            exif_map.get("DateTimeOriginal") or exif_map.get("DateTime")
        ),
        "software": _format_exif_value(exif_map.get("Software")),
        "iso": _format_exif_value(iso_val),
        "exposure_time": (
            f"{_format_exif_value(exposure_val)} s" if exposure_val is not None else "Unavailable"
        ),
        "aperture": (
            f"f/{_format_exif_value(aperture_val)}" if aperture_val is not None else "Unavailable"
        ),
        "focal_length": (
            f"{_format_exif_value(focal_val)} mm" if focal_val is not None else "Unavailable"
        ),
        "orientation": orientation_str,
        "compression": compression_str,
        "icc_color_profile": icc_summary,
        "xmp_metadata": xmp_info["present"],
        "xmp_creator_tool": xmp_info["creator_tool"],
        "gps_privacy_notice": (
            "GPS coordinates were present in EXIF and intentionally omitted from this report."
            if gps_stripped
            else "No GPS coordinates exposed."
        ),
    }


def extract_image_forensics(img: Image.Image, raw_bytes: bytes) -> dict[str, Any]:
    """
    Compute lightweight supporting forensic observations using OpenCV, Pillow, and NumPy.
    These observations assist human review and are NOT definitive proof on their own.
    """
    rgb_img = img.convert("RGB")
    # Downscale very large images for fast CPU forensic stats while preserving detail
    max_side = 1024
    if max(rgb_img.size) > max_side:
        rgb_for_stats = rgb_img.copy()
        rgb_for_stats.thumbnail((max_side, max_side), Image.Resampling.LANCZOS)
    else:
        rgb_for_stats = rgb_img

    arr = np.asarray(rgb_for_stats, dtype=np.float32)
    gray = cv2.cvtColor(arr.astype(np.uint8), cv2.COLOR_RGB2GRAY).astype(np.float32)

    # 1. Error Level Analysis (applicable to JPEG only)
    fmt = (img.format or "").upper()
    if fmt in {"JPEG", "MPO"}:
        buf = io.BytesIO()
        rgb_for_stats.save(buf, format="JPEG", quality=90)
        buf.seek(0)
        recompressed = np.asarray(Image.open(buf).convert("RGB"), dtype=np.float32)
        ela_diff = np.abs(arr - recompressed)
        ela_info: dict[str, Any] = {
            "applicable": True,
            "resave_quality": 90,
            "mean_error_level": round(float(np.mean(ela_diff)), 4),
            "std_error_level": round(float(np.std(ela_diff)), 4),
            "max_error_level": round(float(np.max(ela_diff)), 4),
            "high_difference_pixel_pct": round(float(np.mean(ela_diff > 15.0) * 100.0), 3),
        }
    else:
        ela_info = {
            "applicable": False,
            "note": f"Not applicable for {fmt or 'non-JPEG'} format (ELA applies to JPEG images only).",
        }

    # 2. Noise statistics (Laplacian variance + Gaussian residual noise)
    laplacian = cv2.Laplacian(gray, cv2.CV_32F)
    lap_var = float(np.var(laplacian))
    blurred = cv2.GaussianBlur(gray, (3, 3), 0)
    residual = gray - blurred
    noise_std = float(np.std(residual))

    # 3. Pixel intensity distribution (grayscale)
    gray_mean = float(np.mean(gray))
    gray_std = float(np.std(gray))
    dark_clip_pct = float(np.mean(gray <= 2.0) * 100.0)
    bright_clip_pct = float(np.mean(gray >= 253.0) * 100.0)

    # 4. RGB channel analysis
    r_ch, g_ch, b_ch = arr[:, :, 0], arr[:, :, 1], arr[:, :, 2]

    def _safe_corr(a: np.ndarray, b: np.ndarray) -> float:
        a_flat = a.ravel()
        b_flat = b.ravel()
        if np.std(a_flat) < 1e-6 or np.std(b_flat) < 1e-6:
            return 0.0
        return round(float(np.corrcoef(a_flat, b_flat)[0, 1]), 4)

    rgb_stats = {
        "red_mean": round(float(np.mean(r_ch)), 2),
        "green_mean": round(float(np.mean(g_ch)), 2),
        "blue_mean": round(float(np.mean(b_ch)), 2),
        "red_std": round(float(np.std(r_ch)), 2),
        "green_std": round(float(np.std(g_ch)), 2),
        "blue_std": round(float(np.std(b_ch)), 2),
        "rg_correlation": _safe_corr(r_ch, g_ch),
        "gb_correlation": _safe_corr(g_ch, b_ch),
        "rb_correlation": _safe_corr(r_ch, b_ch),
    }

    # 5. Basic texture analysis (Sobel gradient magnitude)
    gx = cv2.Sobel(gray, cv2.CV_32F, 1, 0, ksize=3)
    gy = cv2.Sobel(gray, cv2.CV_32F, 0, 1, ksize=3)
    grad_mag = np.sqrt(gx * gx + gy * gy)
    texture_stats = {
        "sobel_gradient_mean": round(float(np.mean(grad_mag)), 3),
        "sobel_gradient_std": round(float(np.std(grad_mag)), 3),
    }

    # 6. Frequency-domain analysis (2D FFT high-vs-low frequency ratio)
    fft_gray = cv2.resize(gray, (256, 256), interpolation=cv2.INTER_AREA)
    f_shift = np.fft.fftshift(np.fft.fft2(fft_gray))
    mag = np.log1p(np.abs(f_shift))
    cy, cx = 128, 128
    yy, xx = np.ogrid[:256, :256]
    dist = np.sqrt((yy - cy) ** 2 + (xx - cx) ** 2)
    low_energy = float(np.mean(mag[dist <= 32]))
    high_energy = float(np.mean(mag[dist >= 72]))
    freq_ratio = round(high_energy / (low_energy + 1e-6), 4)

    # 7. JPEG compression observations
    if fmt in {"JPEG", "MPO"}:
        qtables = getattr(img, "quantization", None)
        jpeg_obs: dict[str, Any] = {
            "applicable": True,
            "quantization_tables_count": len(qtables) if qtables else 0,
            "progressive": bool(img.info.get("progressive", False)),
            "jfif_version": str(img.info.get("jfif_version", "Unavailable")),
        }
    else:
        jpeg_obs = {
            "applicable": False,
            "note": f"Not applicable ({fmt or 'non-JPEG'} image).",
        }

    return {
        "sha256": compute_sha256(raw_bytes),
        "error_level_analysis": ela_info,
        "noise_statistics": {
            "laplacian_variance": round(lap_var, 3),
            "residual_noise_std": round(noise_std, 4),
        },
        "pixel_intensity_distribution": {
            "grayscale_mean": round(gray_mean, 2),
            "grayscale_std": round(gray_std, 2),
            "dark_clipping_pct": round(dark_clip_pct, 3),
            "bright_clipping_pct": round(bright_clip_pct, 3),
        },
        "rgb_channel_analysis": rgb_stats,
        "texture_analysis": texture_stats,
        "frequency_domain_analysis": {
            "low_frequency_log_energy": round(low_energy, 4),
            "high_frequency_log_energy": round(high_energy, 4),
            "high_to_low_frequency_ratio": freq_ratio,
        },
        "jpeg_compression_observations": jpeg_obs,
        "forensic_disclaimer": (
            "These forensic measurements and metadata fields are supporting observations only "
            "and do not independently prove whether an image is real or AI-generated."
        ),
    }


def analyze_image(file_bytes: bytes, filename: str = "uploaded_image.jpg") -> dict[str, Any]:
    """
    Analyze an uploaded JPG/JPEG/PNG image for AI-generated vs. real photograph
    authenticity using the locally loaded pre-trained deep-learning model,
    plus genuine metadata and supporting forensic observations.
    """
    start = time.perf_counter()
    file_hash = compute_sha256(file_bytes)

    with Image.open(io.BytesIO(file_bytes)) as img:
        img.load()
        metadata = extract_image_metadata(img, file_bytes)
        forensics = extract_image_forensics(img, file_bytes)
        rgb_image = img.convert("RGB")

    processor, model, meta = load_deepfake_model()

    inputs = processor(images=rgb_image, return_tensors="pt")
    with torch.no_grad():
        outputs = model(**inputs)
        probs = torch.softmax(outputs.logits, dim=-1)[0].cpu().numpy()

    id2label = {int(k): str(v) for k, v in model.config.id2label.items()}
    ai_label_ids = [int(i) for i in meta.get("ai_label_ids", [])]
    if not ai_label_ids:
        # Fallback resolution from label names
        for idx, lbl in id2label.items():
            if any(tok in lbl.lower() for tok in ("ai", "fake", "artificial", "synthetic", "generated", "deepfake")):
                ai_label_ids.append(idx)

    ai_probability = float(sum(probs[i] for i in ai_label_ids))
    ai_probability = max(0.0, min(1.0, ai_probability))
    real_probability = round(1.0 - ai_probability, 4)

    # Classification strictly driven by the deep-learning model (never filename/size/EXIF/ELA)
    risk_score = clamp_risk_score(ai_probability * 100.0)
    is_uncertain = 0.40 <= ai_probability <= 0.60
    risk_level = classify_risk_level(risk_score, is_uncertain=is_uncertain)

    indicators: list[str] = []
    if is_uncertain:
        verdict = "Uncertain"
        indicators.append(
            f"Deep-learning model prediction is near the decision boundary (AI score: {ai_probability:.2f})"
        )
        explanation = (
            f"The pre-trained deep-learning model returned an inconclusive AI-generation score "
            f"({ai_probability:.2f}). Image authenticity cannot be determined reliably from this scan alone."
        )
    elif ai_probability > 0.60:
        verdict = "Likely AI-generated image"
        indicators.append(
            f"Pre-trained deep-learning classifier indicates AI-generated image patterns (score: {ai_probability:.2f})"
        )
        explanation = (
            f"The pre-trained vision model estimated a {ai_probability * 100:.1f}% probability that "
            "this image is AI-generated rather than a real camera photograph. Supporting metadata "
            "and forensic statistics are included below for review."
        )
    else:
        verdict = "Likely real photograph"
        indicators.append(
            f"Pre-trained deep-learning classifier aligns with real photograph patterns (real score: {real_probability:.2f})"
        )
        explanation = (
            f"The pre-trained vision model estimated a {real_probability * 100:.1f}% probability that "
            "this is a real photograph (AI-generation score: "
            f"{ai_probability:.2f}). Note: automated detection cannot guarantee image authenticity."
        )

    # Supporting factual observations (explicitly labeled as non-definitive)
    if not metadata["exif_present"]:
        indicators.append("Supporting observation: camera EXIF metadata is unavailable (common after social media re-saving)")
    else:
        indicators.append("Supporting observation: EXIF metadata tags are present")

    if forensics["error_level_analysis"]["applicable"]:
        ela_mean = forensics["error_level_analysis"]["mean_error_level"]
        indicators.append(f"Supporting observation: JPEG ELA mean difference is {ela_mean}")

    duration = round(time.perf_counter() - start, 4)

    class_probabilities = {
        id2label[idx]: round(float(probs[idx]), 4) for idx in range(len(probs))
    }

    return {
        "module_type": "deepfake",
        "verdict": verdict,
        "risk_score": risk_score,
        "model_score": round(ai_probability, 4),
        "risk_level": risk_level,
        "detected_indicators": indicators,
        "extracted_features": {
            "ai_probability": round(ai_probability, 4),
            "real_probability": real_probability,
            "class_probabilities": class_probabilities,
            "forensic_observations": forensics,
        },
        "metadata": metadata,
        "file_hash": file_hash,
        "explanation": explanation,
        "scope_notice": (
            "Scope: Real photograph vs. AI-generated image detection only (JPG, JPEG, PNG). "
            "Does not claim video deepfake, audio deepfake, or all facial manipulation detection."
        ),
        "scoring_policy": (
            "Model score is the pre-trained neural network's predicted probability that the image "
            "is AI-generated (0.00-1.00). Scores between 0.40 and 0.60 are reported as Uncertain. "
            "Filename, file size, missing metadata, and ELA do not override the neural network verdict."
        ),
        "model_name": meta.get("model_name", "Pre-trained AI Image Detector"),
        "model_version": meta.get("model_version", "1.0.0"),
        "analysis_duration": duration,
    }
