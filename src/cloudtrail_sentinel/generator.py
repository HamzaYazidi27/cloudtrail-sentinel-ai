"""Générateur reproductible du corpus de laboratoire CloudTrail annoté.

Principes anti-fuite / anti-circularité :
- les labels viennent de la construction des scénarios, jamais des règles ;
- train / validation / test occupent des périodes disjointes et les
  instances de scénario ne sont jamais partagées entre splits ;
- le scénario de démonstration est généré séparément, avec une identité,
  une IP et une date jamais utilisées à l'entraînement ;
- les annotations vivent dans des fichiers séparés des événements
  CloudTrail, pour qu'aucun label ne fuite dans les features.
"""
from __future__ import annotations

import json
import random
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

ACCOUNT = "123456789012"
REGION = "eu-west-3"

# (eventSource, eventName, readOnly, poids)
Action = tuple[str, str, bool, int]


@dataclass
class Persona:
    name: str
    identity_type: str
    hours: tuple[int, int]  # plage d'activité habituelle [début, fin)
    ips: list[str]
    user_agent: str
    events_per_day: tuple[int, int]
    error_rate: float
    actions: list[Action] = field(default_factory=list)

    @property
    def arn(self) -> str:
        kind = "role" if self.identity_type == "AssumedRole" else "user"
        return f"arn:aws:iam::{ACCOUNT}:{kind}/{self.name}"


PERSONAS: list[Persona] = [
    Persona(
        name="dev.martin", identity_type="IAMUser", hours=(9, 18),
        ips=["82.64.10.15"], user_agent="aws-cli/2.15.0",
        events_per_day=(40, 70), error_rate=0.03,
        actions=[
            ("sts.amazonaws.com", "GetCallerIdentity", True, 20),
            ("ec2.amazonaws.com", "DescribeInstances", True, 20),
            ("s3.amazonaws.com", "ListBuckets", True, 15),
            ("cloudformation.amazonaws.com", "DescribeStacks", True, 15),
            ("iam.amazonaws.com", "GetUser", True, 10),
            ("iam.amazonaws.com", "ListAccessKeys", True, 8),
            ("iam.amazonaws.com", "ListRoles", True, 5),
            ("logs.amazonaws.com", "DescribeLogGroups", True, 7),
        ],
    ),
    Persona(
        name="admin.sophie", identity_type="IAMUser", hours=(8, 19),
        ips=["82.64.10.20"], user_agent="Mozilla/5.0 (console)",
        events_per_day=(45, 80), error_rate=0.02,
        actions=[
            ("iam.amazonaws.com", "ListUsers", True, 18),
            ("iam.amazonaws.com", "GetUser", True, 18),
            ("iam.amazonaws.com", "ListPolicies", True, 12),
            ("iam.amazonaws.com", "GetPolicy", True, 10),
            ("iam.amazonaws.com", "ListRoles", True, 10),
            ("iam.amazonaws.com", "ListAccessKeys", True, 8),
            ("cloudtrail.amazonaws.com", "DescribeTrails", True, 6),
            # Écritures IAM légitimes et isolées (onboarding, rotation de clé) :
            # elles empêchent le modèle d'apprendre « écriture IAM = attaque ».
            ("iam.amazonaws.com", "CreateUser", False, 3),
            ("iam.amazonaws.com", "AttachUserPolicy", False, 4),
            ("iam.amazonaws.com", "CreateAccessKey", False, 3),
            ("iam.amazonaws.com", "UpdateLoginProfile", False, 2),
            ("sts.amazonaws.com", "GetCallerIdentity", True, 6),
        ],
    ),
    Persona(
        name="cicd-pipeline", identity_type="AssumedRole", hours=(6, 22),
        ips=["52.47.120.8"], user_agent="aws-sdk-java/2.21.0",
        events_per_day=(60, 110), error_rate=0.02,
        actions=[
            ("sts.amazonaws.com", "AssumeRole", False, 25),
            ("sts.amazonaws.com", "GetCallerIdentity", True, 20),
            ("cloudformation.amazonaws.com", "DescribeStacks", True, 20),
            ("cloudformation.amazonaws.com", "CreateChangeSet", False, 10),
            ("ec2.amazonaws.com", "DescribeInstances", True, 10),
            ("s3.amazonaws.com", "ListBuckets", True, 10),
            ("iam.amazonaws.com", "GetRole", True, 5),
        ],
    ),
    Persona(
        name="auditor.readonly", identity_type="IAMUser", hours=(9, 17),
        ips=["90.12.44.31"], user_agent="aws-cli/2.15.0",
        events_per_day=(50, 85), error_rate=0.01,
        actions=[
            ("iam.amazonaws.com", "ListUsers", True, 20),
            ("iam.amazonaws.com", "ListRoles", True, 18),
            ("iam.amazonaws.com", "ListPolicies", True, 15),
            ("iam.amazonaws.com", "GetPolicy", True, 15),
            ("iam.amazonaws.com", "GetUser", True, 12),
            ("iam.amazonaws.com", "ListAccessKeys", True, 10),
            ("cloudtrail.amazonaws.com", "DescribeTrails", True, 5),
            ("cloudtrail.amazonaws.com", "GetTrailStatus", True, 5),
        ],
    ),
    Persona(
        name="backup.service", identity_type="AssumedRole", hours=(0, 5),
        ips=["52.47.120.99"], user_agent="aws-sdk-python/1.34.0",
        events_per_day=(25, 45), error_rate=0.01,
        actions=[
            ("s3.amazonaws.com", "ListBuckets", True, 30),
            ("ec2.amazonaws.com", "DescribeSnapshots", True, 25),
            ("ec2.amazonaws.com", "CreateSnapshot", False, 20),
            ("ec2.amazonaws.com", "DescribeVolumes", True, 15),
            ("sts.amazonaws.com", "GetCallerIdentity", True, 10),
        ],
    ),
]

LEGIT_POLICIES = ["ReadOnlyAccess", "AmazonS3ReadOnlyAccess", "CloudWatchReadOnlyAccess"]
USER_POOL = ["dev.martin", "admin.sophie", "auditor.readonly", "stagiaire.leo", "support.nina"]


def _event(rng: random.Random, persona: Persona, when: datetime, source: str,
           name: str, read_only: bool, *, ip: str | None = None,
           region: str = REGION, user_agent: str | None = None,
           params: dict | None = None, error: str | None = None) -> dict:
    event = {
        "eventVersion": "1.08",
        "userIdentity": {
            "type": persona.identity_type,
            "principalId": f"AIDA{abs(hash(persona.name)) % 10**12:012d}",
            "arn": persona.arn,
            "accountId": ACCOUNT,
            "accessKeyId": "AKIA" + "".join(rng.choices("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", k=16)),
            "userName": persona.name,
        },
        "eventTime": when.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "eventSource": source,
        "eventName": name,
        "awsRegion": region,
        "sourceIPAddress": ip or rng.choice(persona.ips),
        "userAgent": user_agent or persona.user_agent,
        "requestParameters": params or {},
        "responseElements": None,
        "recipientAccountId": ACCOUNT,
        "eventID": str(uuid.UUID(int=rng.getrandbits(128))),
        "readOnly": read_only,
        "eventType": "AwsApiCall",
        "managementEvent": True,
    }
    if error:
        event["errorCode"] = error
        event["errorMessage"] = f"User is not authorized to perform: {name}"
    return event


def _params_for(rng: random.Random, persona: Persona, name: str) -> dict:
    if name in {"GetUser", "ListAccessKeys", "UpdateLoginProfile"}:
        return {"userName": rng.choice(USER_POOL)}
    if name == "CreateUser":
        return {"userName": rng.choice(["stagiaire.leo", "support.nina", "dev.ines"])}
    if name == "AttachUserPolicy":
        return {"userName": rng.choice(USER_POOL),
                "policyArn": f"arn:aws:iam::aws:policy/{rng.choice(LEGIT_POLICIES)}"}
    if name == "CreateAccessKey":
        return {"userName": persona.name}
    if name == "AssumeRole":
        return {"roleArn": f"arn:aws:iam::{ACCOUNT}:role/deploy-role"}
    return {}


def _normal_day(rng: random.Random, persona: Persona, day: datetime) -> list[dict]:
    events = []
    count = rng.randint(*persona.events_per_day)
    for _ in range(count):
        start, end = persona.hours
        when = day + timedelta(hours=rng.uniform(start, end),
                               minutes=rng.uniform(0, 59))
        source, name, read_only, _ = rng.choices(
            persona.actions, weights=[a[3] for a in persona.actions])[0]
        error = "AccessDenied" if rng.random() < persona.error_rate else None
        ip = (f"{rng.randint(11, 220)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
              if rng.random() < 0.03 else None)  # VPN / déplacement bénin
        region = REGION if rng.random() < 0.98 else "eu-central-1"
        ua = persona.user_agent if rng.random() < 0.97 else "aws-cli/2.9.0"
        events.append(_event(rng, persona, when, source, name, read_only,
                             ip=ip, region=region, user_agent=ua,
                             params=_params_for(rng, persona, name), error=error))
    # Sessions légitimes en rafale : audit IAM ou onboarding d'un employé.
    # Elles ressemblent partiellement aux scénarios et créent de vrais faux positifs.
    if persona.name in {"auditor.readonly", "admin.sophie"} and rng.random() < 0.6:
        start = day + timedelta(hours=rng.uniform(*persona.hours))
        for i in range(rng.randint(8, 14)):
            name = rng.choice(["ListUsers", "ListRoles", "ListPolicies", "GetPolicy", "GetUser"])
            events.append(_event(rng, persona, start + timedelta(seconds=40 * i),
                                 "iam.amazonaws.com", name, True,
                                 params=_params_for(rng, persona, name),
                                 error="AccessDenied" if rng.random() < 0.08 else None))
    if persona.name == "admin.sophie" and rng.random() < 0.35:
        start = day + timedelta(hours=rng.uniform(*persona.hours))
        new_user = rng.choice(["stagiaire.leo", "support.nina", "dev.ines"])
        for i, (name, params) in enumerate([
                ("CreateUser", {"userName": new_user}),
                ("AttachUserPolicy", {"userName": new_user,
                                      "policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}),
                ("CreateAccessKey", {"userName": new_user})]):
            events.append(_event(rng, persona, start + timedelta(minutes=3 * i),
                                 "iam.amazonaws.com", name, False, params=params))
    return events


def _scenario_start(rng: random.Random, persona: Persona, day: datetime) -> tuple[datetime, str, str]:
    """Heure/IP/région d'attaque : souvent hors habitudes, pas toujours."""
    if rng.random() < 0.45:  # hors horaires habituels
        hour = rng.choice([1, 2, 3, 4, 22, 23])
    else:
        hour = rng.randint(*persona.hours)
    when = day + timedelta(hours=hour, minutes=rng.randint(0, 50))
    ip = (f"{rng.randint(11, 220)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
          if rng.random() < 0.65 else rng.choice(persona.ips))
    region = REGION if rng.random() < 0.8 else rng.choice(["us-east-1", "eu-central-1"])
    return when, ip, region


def _escalation(rng, persona, day):
    when, ip, region = _scenario_start(rng, persona, day)
    steps = [(_event(rng, persona, when, "iam.amazonaws.com", "ListUsers", True,
                     ip=ip, region=region), 0)]
    when += timedelta(minutes=rng.uniform(1, 4))
    variant = rng.choice(["admin", "wildcard", "iamfull"])
    if variant == "admin":
        steps.append((_event(rng, persona, when, "iam.amazonaws.com", "AttachUserPolicy",
                             False, ip=ip, region=region,
                             params={"userName": persona.name,
                                     "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}), 1))
    elif variant == "wildcard":
        steps.append((_event(rng, persona, when, "iam.amazonaws.com", "PutUserPolicy",
                             False, ip=ip, region=region,
                             params={"userName": persona.name, "policyName": "debug-policy",
                                     "policyDocument": '{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}'}), 1))
    else:
        steps.append((_event(rng, persona, when, "iam.amazonaws.com", "AttachUserPolicy",
                             False, ip=ip, region=region,
                             params={"userName": persona.name,
                                     "policyArn": "arn:aws:iam::aws:policy/IAMFullAccess"}), 1))
    when += timedelta(minutes=rng.uniform(1, 5))
    if rng.random() < 0.8:
        steps.append((_event(rng, persona, when, "iam.amazonaws.com", "CreateAccessKey",
                             False, ip=ip, region=region,
                             params={"userName": persona.name}), 1))
    else:
        steps.append((_event(rng, persona, when, "sts.amazonaws.com", "AssumeRole",
                             False, ip=ip, region=region,
                             params={"roleArn": f"arn:aws:iam::{ACCOUNT}:role/admin-role"}), 1))
    return steps


def _persistence(rng, persona, day):
    when, ip, region = _scenario_start(rng, persona, day)
    backdoor = rng.choice(["svc-backup2", "support.admin", "deploy-helper", "audit-sync"])
    policy = rng.choice(["AdministratorAccess", "IAMFullAccess", "PowerUserAccess"])
    sequence = [
        ("iam.amazonaws.com", "CreateUser", {"userName": backdoor}),
        ("iam.amazonaws.com", "CreateLoginProfile", {"userName": backdoor}),
        ("iam.amazonaws.com", "AttachUserPolicy",
         {"userName": backdoor, "policyArn": f"arn:aws:iam::aws:policy/{policy}"}),
        ("iam.amazonaws.com", "CreateAccessKey", {"userName": backdoor}),
    ]
    if rng.random() < 0.3:  # variante : la clé avant la policy
        sequence[2], sequence[3] = sequence[3], sequence[2]
    steps = []
    for source, name, params in sequence:
        steps.append((_event(rng, persona, when, source, name, False,
                             ip=ip, region=region, params=params), 1))
        when += timedelta(minutes=rng.uniform(1, 4))
    return steps


def _recon_evasion(rng, persona, day):
    when, ip, region = _scenario_start(rng, persona, day)
    steps = []
    for _ in range(rng.randint(8, 20)):
        name = rng.choice(["ListUsers", "ListRoles", "ListPolicies", "GetPolicy", "GetUser"])
        error = "AccessDenied" if rng.random() < 0.45 else None
        steps.append((_event(rng, persona, when, "iam.amazonaws.com", name, True,
                             ip=ip, region=region,
                             params=_params_for(rng, persona, name), error=error), 1))
        when += timedelta(seconds=rng.uniform(15, 45))
    name = rng.choice(["StopLogging", "DeleteTrail", "UpdateTrail"])
    error = "AccessDenied" if rng.random() < 0.3 else None
    steps.append((_event(rng, persona, when, "cloudtrail.amazonaws.com", name, False,
                         ip=ip, region=region,
                         params={"name": "organization-trail"}, error=error), 1))
    return steps


SCENARIOS = {
    "escalade_privileges": _escalation,
    "persistance_backdoor": _persistence,
    "reconnaissance_evasion": _recon_evasion,
}

SPLITS = {  # (premier jour, nb de jours, instances par scénario)
    "train": (datetime(2026, 1, 5, tzinfo=timezone.utc), 14, 36),
    "validation": (datetime(2026, 1, 19, tzinfo=timezone.utc), 4, 14),
    "test": (datetime(2026, 1, 23, tzinfo=timezone.utc), 5, 18),
}
ACTORS = ["dev.martin", "admin.sophie", "cicd-pipeline", "auditor.readonly"]


def generate_split(split: str, seed: int = 42) -> tuple[list[dict], list[dict]]:
    """Renvoie (événements CloudTrail, annotations) pour un split."""
    rng = random.Random(f"{seed}-{split}")
    first_day, n_days, n_instances = SPLITS[split]
    events: list[dict] = []
    labels: list[dict] = []

    def add(event: dict, label: int, scenario: str, instance: str | None):
        events.append(event)
        labels.append({"eventID": event["eventID"], "label": label,
                       "scenario": scenario, "instance_id": instance, "split": split})

    for offset in range(n_days):
        day = first_day + timedelta(days=offset)
        for persona in PERSONAS:
            for event in _normal_day(rng, persona, day):
                add(event, 0, "normal", None)

    by_name = {p.name: p for p in PERSONAS}
    for scenario, builder in SCENARIOS.items():
        for i in range(n_instances):
            persona = by_name[rng.choice(ACTORS)]
            day = first_day + timedelta(days=rng.randrange(n_days))
            instance = f"{split}-{scenario}-{i:03d}"
            for event, label in builder(rng, persona, day):
                add(event, label, scenario if label else "normal", instance)

    order = sorted(range(len(events)), key=lambda i: events[i]["eventTime"])
    return [events[i] for i in order], [labels[i] for i in order]


def generate_demo(seed: int = 777) -> tuple[list[dict], list[dict]]:
    """Fichiers de soutenance : activité normale, puis changement de privilèges.

    Identité, IP et date inédites : ce scénario n'a jamais été vu à
    l'entraînement, comme exigé pour une démonstration honnête.
    """
    rng = random.Random(seed)
    demo_persona = Persona(
        name="dev.ines", identity_type="IAMUser", hours=(9, 18),
        ips=["88.120.5.44"], user_agent="aws-cli/2.15.0",
        events_per_day=(20, 20), error_rate=0.0,
        actions=PERSONAS[0].actions,
    )
    day = datetime(2026, 2, 2, tzinfo=timezone.utc)
    normal = _normal_day(rng, demo_persona, day)
    normal.sort(key=lambda e: e["eventTime"])

    start = day + timedelta(hours=14, minutes=5)
    ip = "203.0.113.77"  # IP de documentation, jamais vue
    attack = [
        _event(rng, demo_persona, start, "iam.amazonaws.com", "ListUsers", True, ip=ip),
        _event(rng, demo_persona, start + timedelta(minutes=2), "iam.amazonaws.com",
               "AttachUserPolicy", False, ip=ip,
               params={"userName": "dev.ines",
                       "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}),
        _event(rng, demo_persona, start + timedelta(minutes=4), "iam.amazonaws.com",
               "CreateAccessKey", False, ip=ip, params={"userName": "dev.ines"}),
    ]
    return normal, attack


def write_dataset(out_dir: Path, seed: int = 42) -> dict[str, int]:
    out_dir.mkdir(parents=True, exist_ok=True)
    counts: dict[str, int] = {}
    for split in SPLITS:
        events, labels = generate_split(split, seed)
        (out_dir / f"{split}.json").write_text(
            json.dumps({"Records": events}, indent=1), encoding="utf-8")
        with (out_dir / f"labels_{split}.jsonl").open("w", encoding="utf-8") as fh:
            for label in labels:
                fh.write(json.dumps(label) + "\n")
        counts[split] = len(events)
    normal, attack = generate_demo()
    (out_dir / "demo_normal.json").write_text(
        json.dumps({"Records": normal}, indent=1), encoding="utf-8")
    (out_dir / "demo_changement_privileges.json").write_text(
        json.dumps({"Records": attack}, indent=1), encoding="utf-8")
    counts["demo_normal"] = len(normal)
    counts["demo_changement_privileges"] = len(attack)
    return counts
