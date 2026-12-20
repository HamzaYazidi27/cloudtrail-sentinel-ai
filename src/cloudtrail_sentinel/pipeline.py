"""Pipeline complet : génération → features → règles + ML → fusion → évaluation."""
from __future__ import annotations

import numpy as np
import pandas as pd

from . import generator
from .evaluation import APPROACHES, choose_threshold, evaluate_approach
from .features import Baseline, build_features
from .fusion import CRITICAL_FLOOR, StackingFusion, fuse, ml_reasons, severity
from .ml import HybridML
from .models import CloudTrailEvent, parse_records
from .rules import score_rules


class Sentinel:
    """Détecteur entraîné, prêt à scorer des événements CloudTrail."""

    def __init__(self, seed: int = 42):
        self.seed = seed
        self.baseline: Baseline | None = None
        self.ml: HybridML | None = None
        self.stacking: StackingFusion | None = None
        self.thresholds: dict[str, float] = {}

    # -- entraînement -----------------------------------------------------
    def _frame(self, split: str) -> pd.DataFrame:
        raw_events, labels = generator.generate_split(split, self.seed)
        events = parse_records({"Records": raw_events})
        if split == "train":
            self.baseline = Baseline.learn(events, labels)
        features = build_features(events, self.baseline)
        label_frame = pd.DataFrame(labels)[["eventID", "label", "scenario", "instance_id"]]
        return features.merge(label_frame, on="eventID", how="left")

    def train(self) -> dict:
        train = self._frame("train")
        validation = self._frame("validation")
        test = self._frame("test")

        self.ml = HybridML(self.seed).fit(train, train["label"].to_numpy())

        # Fusion apprise sur la validation uniquement ; le seuil hybride est
        # choisi sur les prédictions out-of-fold, jamais sur le test.
        validation = self._score_base(validation)
        self.stacking = StackingFusion().fit(validation)
        validation["score_hybride_oof"] = self.stacking.oof_scores
        validation["score_ancienne_fusion"] = fuse(validation)["score_final"]
        validation["score_final"] = validation["score_hybride_oof"]
        test = self._score_frame(test)
        test["score_ancienne_fusion"] = fuse(test)["score_final"]

        columns = {**APPROACHES, "hybride_ancienne_fusion": "score_ancienne_fusion"}
        for approach, column in columns.items():
            self.thresholds[approach] = choose_threshold(
                validation[column].to_numpy(), validation["label"].to_numpy())

        results = {
            "seed": self.seed,
            "tailles": {
                "train_evenements": int(len(train)),
                "validation_evenements": int(len(validation)),
                "validation_evenements_suspects": int(validation["label"].sum()),
                "test_evenements": int(len(test)),
                "test_evenements_suspects": int(test["label"].sum()),
            },
            "fusion": {
                "methode": "stacking logistique appris sur validation "
                           "(scores règles/IF/RF + règle critique + indices), "
                           "seuil choisi sur prédictions out-of-fold groupées "
                           "par instance, plancher critique 85",
                "coefficients": self.stacking.coefficients(),
            },
            "validation": {
                approach: evaluate_approach(
                    validation, column, self.thresholds[approach],
                    n_days=generator.SPLITS["validation"][1])
                for approach, column in columns.items()
            },
            "approches": {
                approach: evaluate_approach(
                    test, column, self.thresholds[approach],
                    n_days=generator.SPLITS["test"][1])
                for approach, column in columns.items()
            },
            "importance_features_random_forest": [
                {"feature": name, "importance": round(float(value), 4)}
                for name, value in self.ml.feature_importance()[:10]
            ],
        }
        return results

    # -- scoring ----------------------------------------------------------
    def _score_base(self, features: pd.DataFrame) -> pd.DataFrame:
        scored = features.merge(score_rules(features), on="eventID")
        return scored.merge(self.ml.predict_scores(features), on="eventID")

    def _score_frame(self, features: pd.DataFrame) -> pd.DataFrame:
        scored = self._score_base(features)
        if self.stacking is not None and self.stacking.model is not None:
            scored = self.stacking.apply(scored)
        else:
            scored = fuse(scored)
        # Cold start : une identité absente du profil d'habitudes n'a pas
        # d'historique comportemental ; les scores IA n'y sont pas calibrés
        # (une nouvelle identité qui lit IAM paraît « anormale »). On
        # retombe alors sur les règles connues, plancher critique inclus,
        # le temps d'apprendre son profil.
        known = set(self.baseline.hours) if self.baseline else set()
        scored["cold_start"] = ~scored["identity"].isin(known)
        if scored["cold_start"].any():
            rules_score = np.where(
                scored["critical_rule"],
                np.maximum(scored["score_rules"], CRITICAL_FLOOR),
                scored["score_rules"])
            scored.loc[scored["cold_start"], "score_final"] = rules_score[
                scored["cold_start"].to_numpy()]
            scored["severity"] = [severity(s) for s in scored["score_final"]]
        return scored

    def score_events(self, events: list[CloudTrailEvent]) -> pd.DataFrame:
        if self.ml is None or self.baseline is None:
            self.train()
        features = build_features(events, self.baseline)
        scored = self._score_frame(features)
        scored["reasons_ml"] = [ml_reasons(row) for _, row in scored.iterrows()]
        threshold = self.thresholds.get("hybride", 55.0)
        # Une règle critique alerte toujours, même si le plancher (85) est
        # sous le seuil hybride choisi sur validation.
        scored["is_alert"] = (scored["score_final"] >= threshold) | scored["critical_rule"]
        return scored.sort_values("eventTime").reset_index(drop=True)

    def alerts(self, events: list[CloudTrailEvent]) -> list[dict]:
        scored = self.score_events(events)
        by_id = {e.event_id: e for e in events}
        alerts = []
        for _, row in scored[scored["is_alert"]].iterrows():
            event = by_id[row["eventID"]]
            alerts.append({
                "eventID": row["eventID"],
                "eventTime": event.event_time.isoformat(),
                "identity": row["identity"],
                "eventName": row["eventName"],
                "eventSource": event.event_source,
                "sourceIPAddress": event.source_ip_address,
                "awsRegion": event.aws_region,
                "score_final": round(float(row["score_final"]), 1),
                "score_rules": round(float(row["score_rules"]), 1),
                "score_ml": round(float(row["score_ml"]), 1),
                "severity": row["severity"],
                "justification": list(row["reasons_rules"]) + list(row["reasons_ml"])
                + (["Identité nouvelle (cold start) : décision sur règles connues"]
                   if row.get("cold_start") else []),
            })
        return alerts

    def timeline(self, events: list[CloudTrailEvent]) -> list[dict]:
        scored = self.score_events(events)
        by_id = {e.event_id: e for e in events}
        rows = []
        for _, row in scored.iterrows():
            event = by_id[row["eventID"]]
            rows.append({
                "eventID": row["eventID"],
                "eventTime": event.event_time.isoformat(),
                "identity": row["identity"],
                "eventName": row["eventName"],
                "eventSource": event.event_source,
                "sourceIPAddress": event.source_ip_address,
                "errorCode": event.error_code,
                "score_final": round(float(row["score_final"]), 1),
                "severity": row["severity"],
                "is_alert": bool(row["is_alert"]),
            })
        return rows
