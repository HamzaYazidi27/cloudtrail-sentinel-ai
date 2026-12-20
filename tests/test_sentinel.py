"""Tests unitaires et d'intégration — aucun compte AWS, données fictives."""
import pytest
from fastapi.testclient import TestClient

from cloudtrail_sentinel import generator
from cloudtrail_sentinel.features import Baseline, build_features
from cloudtrail_sentinel.fusion import CRITICAL_FLOOR, fuse, severity
from cloudtrail_sentinel.models import parse_records
from cloudtrail_sentinel.pipeline import Sentinel
from cloudtrail_sentinel.rules import score_rules


@pytest.fixture(scope="module")
def sentinel():
    trained = Sentinel(seed=42)
    trained.train()
    return trained


def test_validation_rejette_json_invalide():
    with pytest.raises(ValueError):
        parse_records({"pas_records": []})
    with pytest.raises(ValueError):
        parse_records({"Records": [{"eventName": "ListUsers"}]})


def test_generateur_reproductible_et_annote():
    events_a, labels_a = generator.generate_split("test", seed=42)
    events_b, _ = generator.generate_split("test", seed=42)
    assert [e["eventID"] for e in events_a] == [e["eventID"] for e in events_b]
    assert len(events_a) == len(labels_a)
    scenarios = {l["scenario"] for l in labels_a if l["label"] == 1}
    assert scenarios == set(generator.SCENARIOS)
    # Aucun label ne fuite dans les événements CloudTrail eux-mêmes.
    assert all("label" not in e and "scenario" not in e for e in events_a)


def test_splits_sans_fuite_instance():
    instances = {}
    for split in generator.SPLITS:
        _, labels = generator.generate_split(split, seed=42)
        instances[split] = {l["instance_id"] for l in labels if l["instance_id"]}
    assert not (instances["train"] & instances["test"])
    assert not (instances["train"] & instances["validation"])


def test_demo_jamais_vue():
    normal, attack = generator.generate_demo()
    train_events, _ = generator.generate_split("train", seed=42)
    train_ips = {e["sourceIPAddress"] for e in train_events}
    assert attack[1]["sourceIPAddress"] not in train_ips
    assert attack[1]["requestParameters"]["policyArn"].endswith("AdministratorAccess")
    assert len(normal) > 0


def test_features_agregation_identite_fenetre():
    raw, labels = generator.generate_split("validation", seed=42)
    events = parse_records({"Records": raw})
    baseline = Baseline.learn(events, labels)
    features = build_features(events, baseline)
    assert len(features) == len(events)
    assert features["count_15m"].max() >= 5  # les rafales sont bien agrégées
    assert set(features["identity"]) <= {p.name for p in generator.PERSONAS}


def test_regle_escalade_critique(sentinel):
    _, attack = generator.generate_demo()
    events = parse_records({"Records": attack})
    features = build_features(events, sentinel.baseline)
    rules = score_rules(features)
    attach = rules[features["eventName"] == "AttachUserPolicy"].iloc[0]
    assert attach["critical_rule"]
    assert attach["score_rules"] >= 55
    assert any("escalade" in r for r in attach["reasons_rules"])


def test_fusion_plancher_critique():
    import pandas as pd

    frame = pd.DataFrame({
        "score_rules": [60.0, 10.0],
        "score_ml": [0.0, 0.0],
        "critical_rule": [True, False],
    })
    fused = fuse(frame)
    assert fused.loc[0, "score_final"] == CRITICAL_FLOOR
    assert fused.loc[1, "score_final"] == pytest.approx(5.5)
    assert severity(90) == "critique" and severity(10) == "faible"


def test_pipeline_demo_alerte_et_normal_calme(sentinel):
    normal, attack = generator.generate_demo()
    normal_alerts = sentinel.alerts(parse_records({"Records": normal}))
    attack_alerts = sentinel.alerts(parse_records({"Records": attack}))
    assert len(attack_alerts) >= 1
    assert attack_alerts[0]["severity"] in {"élevé", "critique"}
    assert attack_alerts[0]["justification"]
    assert len(normal_alerts) == 0


def test_api_ingestion_scoring_alertes():
    from api.main import app

    client = TestClient(app)
    assert client.get("/health").json()["status"] == "ok"
    _, attack = generator.generate_demo()
    response = client.post("/ingest", json={"Records": attack})
    assert response.status_code == 200
    assert response.json()["alerts"] >= 1
    alerts = client.get("/alerts").json()["alerts"]
    assert alerts and alerts[0]["justification"]
    timeline = client.get("/timeline").json()["timeline"]
    assert len(timeline) == len(attack)
    bad = client.post("/ingest", json={"Records": [{"eventName": "X"}]})
    assert bad.status_code == 422


def test_stacking_appris_validation_plancher_critique(sentinel):
    assert sentinel.stacking is not None and sentinel.stacking.model is not None
    assert set(sentinel.stacking.coefficients()) >= {
        "score_rules", "score_isolation_forest", "score_random_forest"}
    _, attack = generator.generate_demo()
    scored = sentinel.score_events(parse_records({"Records": attack}))
    attach = scored[scored["eventName"] == "AttachUserPolicy"].iloc[0]
    assert attach["score_final"] >= CRITICAL_FLOOR
    assert attach["is_alert"]
