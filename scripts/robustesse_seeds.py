"""Robustesse multi-seed : même protocole complet, seeds différents.

Chaque seed régénère les données et réentraîne tout (modèles, fusion,
seuils sur validation). On rapporte moyenne ± écart-type du test ; le
résultat principal reste celui du seed 42, jamais le meilleur seed.
"""
import json
import statistics
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cloudtrail_sentinel.pipeline import Sentinel  # noqa: E402

SEEDS = [42, 1, 7, 123]
APPROACHES = ["regles_seules", "ia_seule", "hybride_ancienne_fusion", "hybride"]
METRICS = ["precision_evenement", "recall_evenement", "f1_evenement",
           "faux_positifs_total", "delai_detection_moyen_minutes"]

if __name__ == "__main__":
    per_seed = {}
    for seed in SEEDS:
        results = Sentinel(seed=seed).train()
        per_seed[str(seed)] = {
            approach: {metric: results["approches"][approach][metric]
                       for metric in METRICS}
            | {"recall_par_scenario":
               results["approches"][approach]["recall_par_scenario"]}
            for approach in APPROACHES
        }
        print(f"seed {seed} terminé")

    summary = {}
    for approach in APPROACHES:
        summary[approach] = {}
        for metric in METRICS:
            values = [per_seed[str(s)][approach][metric] for s in SEEDS]
            summary[approach][metric] = {
                "moyenne": round(statistics.mean(values), 4),
                "ecart_type": round(statistics.pstdev(values), 4),
            }

    out = {"seeds": SEEDS, "par_seed": per_seed, "moyenne_ecart_type": summary}
    root = Path(__file__).resolve().parents[1]
    path = root / "results" / "robustesse.json"
    path.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    print(f"\nÉcrit dans {path}")
