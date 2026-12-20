"""Entraîne les modèles et écrit l'évaluation réelle dans results/evaluation.json."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cloudtrail_sentinel.pipeline import Sentinel  # noqa: E402

if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    results = Sentinel(seed=42).train()
    out = root / "results" / "evaluation.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(results, indent=2, ensure_ascii=False))
    print(f"\nÉcrit dans {out}")
