"""Extraction comportementale : agrégation par identité × fenêtre temporelle.

Chaque événement est décrit par son contexte propre et par l'activité de
la même identité pendant les 15 minutes précédentes (fenêtre glissante).
Le profil « habitudes » (IP, régions, user-agents, horaires connus) est
appris sur le train normal uniquement, puis réutilisé tel quel.
"""
from __future__ import annotations

import math
from collections import defaultdict, deque
from dataclasses import dataclass, field

import pandas as pd

from .models import CloudTrailEvent

WINDOW_MINUTES = 15
RECON_ACTIONS = {"ListUsers", "ListRoles", "ListPolicies", "GetPolicy", "GetUser",
                 "ListAccessKeys", "ListGroups"}
SENSITIVE_ACTIONS = {"AttachUserPolicy", "AttachRolePolicy", "PutUserPolicy",
                     "PutRolePolicy", "CreateAccessKey", "CreateUser",
                     "CreateLoginProfile", "StopLogging", "DeleteTrail",
                     "UpdateAssumeRolePolicy", "CreatePolicyVersion"}

FEATURE_COLUMNS = [
    "hour_sin", "hour_cos", "outside_hours", "new_ip", "new_region", "new_ua",
    "count_15m", "distinct_actions_15m", "read_count_15m", "write_count_15m",
    "iam_write_count_15m", "error_count_15m", "denied_ratio_15m",
    "recon_count_15m", "sensitive_count_15m", "admin_policy", "wildcard_policy",
    "create_key_15m", "create_user_15m", "create_login_15m", "stop_logging_15m",
    "target_self", "target_other", "distinct_ip_15m", "distinct_region_15m",
    "minutes_since_prev", "is_iam", "is_sts", "is_cloudtrail", "is_error",
]


@dataclass
class Baseline:
    """Habitudes connues par identité, apprises sur l'activité normale du train."""

    ips: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    regions: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    user_agents: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    hours: dict[str, tuple[int, int]] = field(default_factory=dict)

    @classmethod
    def learn(cls, events: list[CloudTrailEvent],
              labels: list[dict] | None = None) -> "Baseline":
        label_by_id = {l["eventID"]: l["label"] for l in labels} if labels else {}
        base = cls()
        hours: dict[str, list[int]] = defaultdict(list)
        for event in events:
            if label_by_id.get(event.event_id, 0) == 1:
                continue  # on n'apprend jamais les habitudes sur des attaques
            base.ips[event.identity].add(event.source_ip_address)
            base.regions[event.identity].add(event.aws_region)
            base.user_agents[event.identity].add(event.user_agent)
            hours[event.identity].append(event.event_time.hour)
        for identity, seen in hours.items():
            base.hours[identity] = (min(seen), max(seen))
        return base

    def outside_hours(self, identity: str, hour: int) -> int:
        if identity not in self.hours:
            return 0
        low, high = self.hours[identity]
        return int(hour < low or hour > high)


def _policy_flags(event: CloudTrailEvent) -> tuple[int, int]:
    params = event.request_parameters or {}
    arn = str(params.get("policyArn", ""))
    admin = int("AdministratorAccess" in arn or "IAMFullAccess" in arn)
    doc = str(params.get("policyDocument", ""))
    wildcard = int('"Action":"*"' in doc.replace(" ", "") and '"Resource":"*"' in doc.replace(" ", ""))
    return admin, wildcard


def build_features(events: list[CloudTrailEvent], baseline: Baseline) -> pd.DataFrame:
    """Une ligne par événement, triée chronologiquement."""
    ordered = sorted(events, key=lambda e: e.event_time)
    history: dict[str, deque[CloudTrailEvent]] = defaultdict(deque)
    rows: list[dict] = []
    for event in ordered:
        window = history[event.identity]
        while window and (event.event_time - window[0].event_time).total_seconds() > WINDOW_MINUTES * 60:
            window.popleft()
        recent = list(window) + [event]
        admin, wildcard = _policy_flags(event)
        params = event.request_parameters or {}
        target = params.get("userName")
        errors = sum(1 for e in recent if e.error_code)
        prev_gap = ((event.event_time - window[-1].event_time).total_seconds() / 60
                    if window else 120.0)
        rows.append({
            "eventID": event.event_id,
            "eventTime": event.event_time,
            "identity": event.identity,
            "eventName": event.event_name,
            "hour_sin": math.sin(2 * math.pi * event.event_time.hour / 24),
            "hour_cos": math.cos(2 * math.pi * event.event_time.hour / 24),
            "outside_hours": baseline.outside_hours(event.identity, event.event_time.hour),
            "new_ip": int(event.source_ip_address not in baseline.ips.get(event.identity, set())),
            "new_region": int(event.aws_region not in baseline.regions.get(event.identity, set())),
            "new_ua": int(event.user_agent not in baseline.user_agents.get(event.identity, set())),
            "count_15m": len(recent),
            "distinct_actions_15m": len({e.event_name for e in recent}),
            "read_count_15m": sum(1 for e in recent if e.read_only),
            "write_count_15m": sum(1 for e in recent if not e.read_only),
            "iam_write_count_15m": sum(1 for e in recent
                                       if e.event_source.startswith("iam.") and not e.read_only),
            "error_count_15m": errors,
            "denied_ratio_15m": errors / len(recent),
            "recon_count_15m": sum(1 for e in recent if e.event_name in RECON_ACTIONS),
            "sensitive_count_15m": sum(1 for e in recent if e.event_name in SENSITIVE_ACTIONS),
            "admin_policy": admin,
            "wildcard_policy": wildcard,
            "create_key_15m": sum(1 for e in recent if e.event_name == "CreateAccessKey"),
            "create_user_15m": sum(1 for e in recent if e.event_name == "CreateUser"),
            "create_login_15m": sum(1 for e in recent if e.event_name == "CreateLoginProfile"),
            "stop_logging_15m": sum(1 for e in recent
                                    if e.event_name in {"StopLogging", "DeleteTrail"}),
            "target_self": int(target == event.identity),
            "target_other": int(target is not None and target != event.identity),
            "distinct_ip_15m": len({e.source_ip_address for e in recent}),
            "distinct_region_15m": len({e.aws_region for e in recent}),
            "minutes_since_prev": min(prev_gap, 120.0),
            "is_iam": int(event.event_source.startswith("iam.")),
            "is_sts": int(event.event_source.startswith("sts.")),
            "is_cloudtrail": int(event.event_source.startswith("cloudtrail.")),
            "is_error": int(event.error_code is not None),
        })
        window.append(event)
    return pd.DataFrame(rows)
