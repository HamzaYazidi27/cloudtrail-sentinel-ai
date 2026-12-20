"""Baseline : règles heuristiques explicables (risque connu).

Chaque règle produit des points et une justification lisible. Une règle
« grave » (escalade directe, coupure de journalisation, séquence backdoor)
déclenche le plancher critique lors de la fusion des scores.
"""
from __future__ import annotations

from dataclasses import dataclass

import pandas as pd


@dataclass
class RuleResult:
    score: float
    reasons: list[str]
    critical: bool


def score_row(row: pd.Series) -> RuleResult:
    points = 0.0
    reasons: list[str] = []
    critical = False
    name = row["eventName"]

    if row["admin_policy"] and row["target_self"]:
        points += 55; critical = True
        reasons.append("Policy d'administration attachée à soi-même (escalade directe)")
    elif row["admin_policy"]:
        points += 40
        reasons.append("Policy d'administration attachée à un compte")
    if row["wildcard_policy"]:
        points += 50; critical = True
        reasons.append("Policy inline wildcard Action:* / Resource:*")
    if name == "CreateAccessKey" and row["target_other"]:
        points += 35
        reasons.append("Création d'une clé d'accès pour un autre compte")
    elif name == "CreateAccessKey" and row["sensitive_count_15m"] >= 2:
        points += 30
        reasons.append("Création de clé juste après une action IAM sensible")
    if row["create_user_15m"] and row["create_login_15m"]:
        points += 35
        reasons.append("Séquence backdoor : nouvel utilisateur + mot de passe de connexion")
        if row["admin_policy"] or row["create_key_15m"]:
            critical = True
    if name in {"StopLogging", "DeleteTrail"} and not row["is_error"]:
        points += 55; critical = True
        reasons.append("Désactivation de la journalisation CloudTrail")
    elif name in {"StopLogging", "DeleteTrail", "UpdateTrail"}:
        points += 30
        reasons.append("Tentative de modification de la journalisation CloudTrail")
    if row["recon_count_15m"] >= 8 and row["error_count_15m"] >= 3:
        points += 30
        reasons.append(
            f"Rafale de reconnaissance IAM ({int(row['recon_count_15m'])} lectures, "
            f"{int(row['error_count_15m'])} erreurs en 15 min)")
    if row["new_ip"] and row["iam_write_count_15m"] >= 1:
        points += 20
        reasons.append("Écriture IAM depuis une IP jamais vue pour cette identité")
    if row["outside_hours"] and row["sensitive_count_15m"] >= 1:
        points += 12
        reasons.append("Action sensible hors des horaires habituels de l'identité")
    if row["denied_ratio_15m"] >= 0.4 and row["count_15m"] >= 6:
        points += 15
        reasons.append("Proportion d'erreurs AccessDenied inhabituelle")

    return RuleResult(score=min(points, 100.0), reasons=reasons, critical=critical)


def score_rules(features: pd.DataFrame) -> pd.DataFrame:
    results = [score_row(row) for _, row in features.iterrows()]
    out = features[["eventID"]].copy()
    out["score_rules"] = [r.score for r in results]
    out["reasons_rules"] = [r.reasons for r in results]
    out["critical_rule"] = [r.critical for r in results]
    return out
