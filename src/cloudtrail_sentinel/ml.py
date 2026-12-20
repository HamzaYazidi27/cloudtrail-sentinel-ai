"""Modèles ML : Isolation Forest (non supervisé) + Random Forest (supervisé).

- Isolation Forest est entraîné uniquement sur l'activité normale du train :
  il apprend « à quoi ressemble le normal » et isole ce qui s'en écarte.
- Random Forest est entraîné sur les labels de construction des scénarios
  (jamais sur la sortie des règles : anti-circularité).
- Score IA = moyenne du score d'anomalie normalisé et de la probabilité RF.
"""
from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier

from .features import FEATURE_COLUMNS


class HybridML:
    def __init__(self, seed: int = 42):
        self.seed = seed
        self.isolation = IsolationForest(
            n_estimators=300, contamination=0.02, random_state=seed, n_jobs=-1)
        self.forest = RandomForestClassifier(
            n_estimators=400, class_weight="balanced_subsample",
            min_samples_leaf=2, random_state=seed, n_jobs=-1)
        self._if_low = 0.0   # décision IF très anormale (5e percentile du normal)
        self._if_high = 0.0  # décision IF typique (95e percentile du normal)

    def fit(self, features: pd.DataFrame, labels: np.ndarray) -> "HybridML":
        x = features[FEATURE_COLUMNS].to_numpy(dtype=float)
        normal = x[labels == 0]
        self.isolation.fit(normal)
        decisions = self.isolation.decision_function(normal)
        self._if_low, self._if_high = np.percentile(decisions, [1, 95])
        self.forest.fit(x, labels)
        return self

    def _if_score(self, x: np.ndarray) -> np.ndarray:
        decisions = self.isolation.decision_function(x)
        span = max(self._if_high - self._if_low, 1e-9)
        return np.clip((self._if_high - decisions) / span, 0, 1) * 100

    def predict_scores(self, features: pd.DataFrame) -> pd.DataFrame:
        x = features[FEATURE_COLUMNS].to_numpy(dtype=float)
        if_score = self._if_score(x)
        rf_score = self.forest.predict_proba(x)[:, 1] * 100
        out = features[["eventID"]].copy()
        out["score_isolation_forest"] = if_score
        out["score_random_forest"] = rf_score
        out["score_ml"] = 0.5 * if_score + 0.5 * rf_score
        return out

    def feature_importance(self) -> list[tuple[str, float]]:
        pairs = zip(FEATURE_COLUMNS, self.forest.feature_importances_)
        return sorted(pairs, key=lambda p: p[1], reverse=True)
