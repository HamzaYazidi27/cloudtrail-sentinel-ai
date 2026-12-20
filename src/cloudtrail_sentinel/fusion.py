"""Fusion hybride des scores.

Diagnostic (validation, seed 42) : 37 % des événements suspects ont un
score règles de 0 et la médiane du score règles sur le scénario
reconnaissance/évasion est de 15, contre 81 pour le score IA. Une moyenne
pondérée fixe (55 % règles + 45 % IA) plafonne donc ces événements vers
45-55, sous le seuil d'alerte choisi pour garder ≥ 90 % de précision :
elle dilue exactement le signal que l'IA apporte.

Fusion retenue : stacking par régression logistique apprise sur la
validation uniquement. Entrées : score règles, scores Isolation Forest et
Random Forest, indicateur de règle critique et indices d'explication
observés (nouvelle IP, ratio d'erreurs, erreurs et écritures IAM en
15 min). Le modèle apprend quand faire confiance à chaque source au lieu
d'imposer un poids fixe. Le seuil d'alerte est choisi sur les prédictions
out-of-fold de la validation (validation croisée groupée par instance de
scénario, pour ne pas mélanger les événements d'une même attaque entre
plis), jamais sur le test.

Une règle grave (escalade directe, coupure de journalisation, séquence
backdoor complète) impose toujours un score minimal de 85 : le connu
critique ne doit jamais être dilué par un modèle qui hésite.
"""
from __future__ import annotations

import inspect

import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import GroupKFold

WEIGHT_RULES = 0.55
WEIGHT_ML = 0.45
CRITICAL_FLOOR = 85.0

STACK_FEATURES = [
    "score_rules",
    "score_isolation_forest",
    "score_random_forest",
    "critical_rule",
    "new_ip",
    "denied_ratio_15m",
    "error_count_15m",
    "iam_write_count_15m",
]


def severity(score: float) -> str:
    if score >= 80:
        return "critique"
    if score >= 55:
        return "élevé"
    if score >= 30:
        return "moyen"
    return "faible"


def _apply_floor(scores: np.ndarray, critical: pd.Series) -> np.ndarray:
    return np.where(critical.to_numpy(dtype=bool),
                    np.maximum(scores, CRITICAL_FLOOR), scores)


def fuse(scored: pd.DataFrame) -> pd.DataFrame:
    """Ancienne fusion à poids fixes, conservée comme point de comparaison."""
    out = scored.copy()
    fused = WEIGHT_RULES * out["score_rules"] + WEIGHT_ML * out["score_ml"]
    out["score_final"] = _apply_floor(fused.to_numpy(dtype=float),
                                      out["critical_rule"])
    out["severity"] = [severity(s) for s in out["score_final"]]
    return out


def _make_logistic() -> LogisticRegression:
    # alpha = 1/C sur les versions récentes de scikit-learn, C sinon.
    if "alpha" in inspect.signature(LogisticRegression).parameters:
        return LogisticRegression(alpha=1.0, class_weight="balanced",
                                  max_iter=1000)
    return LogisticRegression(C=1.0, class_weight="balanced", max_iter=1000)


def _stack_matrix(frame: pd.DataFrame) -> np.ndarray:
    x = frame[STACK_FEATURES].to_numpy(dtype=float).copy()
    x[:, :3] /= 100.0  # scores ramenés à [0, 1]
    return x


def _groups(frame: pd.DataFrame) -> np.ndarray:
    """Groupe = instance de scénario, sinon identité × jour (activité normale)."""
    fallback = frame["identity"] + "|" + frame["eventTime"].dt.strftime("%Y-%m-%d")
    return frame["instance_id"].fillna(fallback).to_numpy()


class StackingFusion:
    """Méta-modèle logistique entraîné sur la validation uniquement."""

    def __init__(self) -> None:
        self.model: LogisticRegression | None = None
        self.oof_scores: np.ndarray | None = None

    def fit(self, validation: pd.DataFrame) -> "StackingFusion":
        x = _stack_matrix(validation)
        y = validation["label"].to_numpy()
        oof = np.zeros(len(validation))
        for train_idx, test_idx in GroupKFold(n_splits=5).split(x, y, _groups(validation)):
            fold_model = _make_logistic().fit(x[train_idx], y[train_idx])
            oof[test_idx] = fold_model.predict_proba(x[test_idx])[:, 1] * 100
        self.oof_scores = _apply_floor(oof, validation["critical_rule"])
        self.model = _make_logistic().fit(x, y)
        return self

    def predict_scores(self, frame: pd.DataFrame) -> np.ndarray:
        if self.model is None:
            raise RuntimeError("StackingFusion non entraîné : appeler fit() d'abord.")
        raw = self.model.predict_proba(_stack_matrix(frame))[:, 1] * 100
        return _apply_floor(raw, frame["critical_rule"])

    def apply(self, scored: pd.DataFrame) -> pd.DataFrame:
        out = scored.copy()
        out["score_final"] = self.predict_scores(out)
        out["severity"] = [severity(s) for s in out["score_final"]]
        return out

    def coefficients(self) -> dict[str, float]:
        if self.model is None:
            return {}
        return {name: round(float(value), 3)
                for name, value in zip(STACK_FEATURES, self.model.coef_[0])}


def ml_reasons(row: pd.Series) -> list[str]:
    """Indices d'investigation lisibles, dérivés des features observées."""
    reasons = []
    if row["new_ip"]:
        reasons.append("IP jamais vue pour cette identité")
    if row["outside_hours"]:
        reasons.append("Activité hors des horaires habituels")
    if row["count_15m"] >= 10:
        reasons.append(f"Rafale d'activité : {int(row['count_15m'])} événements en 15 min")
    if row["error_count_15m"] >= 3:
        reasons.append(f"{int(row['error_count_15m'])} erreurs en 15 min")
    if row["iam_write_count_15m"] >= 2:
        reasons.append(f"{int(row['iam_write_count_15m'])} écritures IAM en 15 min")
    if row["new_region"]:
        reasons.append("Région AWS jamais utilisée par cette identité")
    return reasons
