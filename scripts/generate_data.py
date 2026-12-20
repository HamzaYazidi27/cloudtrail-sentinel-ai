"""Génère le corpus annoté et les fichiers de démo dans data/."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cloudtrail_sentinel.generator import write_dataset  # noqa: E402

if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    counts = write_dataset(root / "data", seed=42)
    for name, count in counts.items():
        print(f"{name}: {count} événements")
