"""
Run all training and evaluation pipelines for CyberSentinel AI:
1. Phishing Detection (train + validate + independent test)
2. URL Scanner (train + validate + independent test)
3. Email Analyzer (independent end-to-end pipeline evaluation)
4. Deepfake Detection (verify pre-trained model + local offline save + independent test)
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT))

from backend.training import evaluate_deepfake, evaluate_email, train_phishing, train_url


def main() -> None:
    summary = {}
    print("=== 1/4: Training & Evaluating Phishing Detection ===")
    summary["phishing"] = train_phishing.main()

    print("\n=== 2/4: Training & Evaluating URL Scanner ===")
    summary["url"] = train_url.main()

    print("\n=== 3/4: Evaluating Email Analyzer Pipeline ===")
    summary["email"] = evaluate_email.main()

    print("\n=== 4/4: Verifying & Evaluating Deepfake Image Detector ===")
    summary["deepfake"] = evaluate_deepfake.main()

    print("\n=== FINAL EVALUATION SUMMARY ===")
    for mod, m in summary.items():
        print(
            f"  {mod:10s} | Acc: {m['accuracy']*100:6.2f}% | "
            f"Prec: {m['precision']*100:6.2f}% | Rec: {m['recall']*100:6.2f}% | "
            f"F1: {m['f1_score']*100:6.2f}% | FPR: {m['false_positive_rate']*100:5.2f}% | "
            f"FNR: {m['false_negative_rate']*100:5.2f}%"
        )

    out_file = PROJECT_ROOT / "backend" / "models" / "evaluation_summary.json"
    out_file.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"\nSaved summary to {out_file}")


if __name__ == "__main__":
    main()
