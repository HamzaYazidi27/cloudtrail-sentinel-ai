"""Évaluation : recall par scénario, faux positifs par identité, délai.

Les seuils d'alerte de chaque approche sont choisis sur la validation :
parmi les seuils atteignant au moins 90 % de précision événement (un SOC
ne peut pas traiter un flot de faux positifs), on garde celui qui maximise
le F1, puis on l'applique tel quel au test.
"""
from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.metrics import f1_score, precision_score, recall_score

APPROACHES = {
    "regles_seules": "score_rules",
    "ia_seule": "score_ml",
    "hybride": "score_final",
}
SCENARIOS = ["escalade_privileges", "persistance_backdoor", "reconnaissance_evasion"]


def choose_threshold(scores: np.ndarray, labels: np.ndarray,
                     min_precision: float = 0.90) -> float:
    candidates = []
    for threshold in np.arange(10, 96, 2.5):
        predicted = scores >= threshold
        candidates.append((
            float(precision_score(labels, predicted, zero_division=0)),
            float(f1_score(labels, predicted, zero_division=0)),
            float(threshold),
        ))
    eligible = [c for c in candidates if c[0] >= min_precision]
    pool = eligible or candidates
    return max(pool, key=lambda c: c[1])[2]


def _dedupe_alerts(frame: pd.DataFrame, gap_minutes: int = 15) -> pd.DataFrame:
    """Regroupe les alertes consécutives d'une identité en un seul incident."""
    kept = []
    last_alert: dict[str, pd.Timestamp] = {}
    for _, row in frame.sort_values("eventTime").iterrows():
        previous = last_alert.get(row["identity"])
        if previous is None or (row["eventTime"] - previous).total_seconds() > gap_minutes * 60:
            kept.append(row)
        last_alert[row["identity"]] = row["eventTime"]
    return pd.DataFrame(kept)


def evaluate_approach(frame: pd.DataFrame, score_column: str, threshold: float,
                      n_days: int) -> dict:
    """frame : features + scores + label/scenario/instance_id, trié chronologiquement."""
    alerts = frame[frame[score_column] >= threshold]
    labels = frame["label"].to_numpy()
    predicted = (frame[score_column] >= threshold).to_numpy()

    recall_by_scenario: dict[str, float] = {}
    delays_minutes: list[float] = []
    delays_events: list[int] = []
    for scenario in SCENARIOS:
        instances = frame[(frame["scenario"] == scenario) & frame["instance_id"].notna()]
        detected = 0
        total = instances["instance_id"].nunique()
        for instance_id, group in instances.groupby("instance_id"):
            suspicious = group[group["label"] == 1].sort_values("eventTime")
            hit = suspicious[suspicious[score_column] >= threshold]
            if len(hit):
                detected += 1
                first = hit.iloc[0]
                delays_minutes.append(
                    (first["eventTime"] - suspicious.iloc[0]["eventTime"]).total_seconds() / 60)
                delays_events.append(
                    int((suspicious["eventTime"] < first["eventTime"]).sum()))
        recall_by_scenario[scenario] = round(detected / total, 4) if total else 0.0

    false_alerts = _dedupe_alerts(alerts[alerts["label"] == 0])
    identities = sorted(frame["identity"].unique())
    fp_per_identity = {
        identity: int((false_alerts["identity"] == identity).sum())
        if len(false_alerts) else 0
        for identity in identities
    }
    return {
        "seuil": threshold,
        "precision_evenement": round(float(precision_score(labels, predicted, zero_division=0)), 4),
        "recall_evenement": round(float(recall_score(labels, predicted, zero_division=0)), 4),
        "f1_evenement": round(float(f1_score(labels, predicted, zero_division=0)), 4),
        "recall_par_scenario": recall_by_scenario,
        "faux_positifs_par_identite": fp_per_identity,
        "faux_positifs_total": int(sum(fp_per_identity.values())),
        "faux_positifs_par_identite_par_jour": round(
            sum(fp_per_identity.values()) / max(len(identities) * n_days, 1), 4),
        "delai_detection_median_minutes": round(float(np.median(delays_minutes)), 2)
        if delays_minutes else None,
        "delai_detection_median_evenements": float(np.median(delays_events))
        if delays_events else None,
        "delai_detection_moyen_minutes": round(float(np.mean(delays_minutes)), 2)
        if delays_minutes else None,
    }
