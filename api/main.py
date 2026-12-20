"""API FastAPI : ingestion CloudTrail, scoring, alertes et chronologie.

Lancement : uvicorn api.main:app --reload --port 8000
Le modèle est entraîné au premier appel sur le corpus de laboratoire
généré avec la seed 42 (aucun compte AWS, aucune donnée réelle).
"""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from fastapi import FastAPI, HTTPException  # noqa: E402
from pydantic import BaseModel  # noqa: E402

from cloudtrail_sentinel.models import parse_records  # noqa: E402
from cloudtrail_sentinel.pipeline import Sentinel  # noqa: E402

app = FastAPI(
    title="CloudTrail Sentinel",
    description="Détection d'anomalies IAM sur journaux AWS CloudTrail fictifs.",
    version="1.0.0",
)

_sentinel = Sentinel(seed=42)
_state: dict[str, Any] = {"events": [], "alerts": [], "timeline": []}


class IngestRequest(BaseModel):
    Records: list[dict[str, Any]]


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "service": "cloudtrail-sentinel",
            "events_ingested": len(_state["events"])}


@app.post("/ingest")
def ingest(payload: IngestRequest) -> dict:
    """Valide, score et stocke un lot d'événements CloudTrail."""
    try:
        events = parse_records(payload.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    alerts = _sentinel.alerts(events)
    timeline = _sentinel.timeline(events)
    _state.update(events=events, alerts=alerts, timeline=timeline)
    return {
        "events_received": len(events),
        "alerts": len(alerts),
        "critical_alerts": sum(1 for a in alerts if a["severity"] == "critique"),
        "threshold_hybride": _sentinel.thresholds.get("hybride"),
    }


@app.post("/score")
def score(payload: IngestRequest) -> dict:
    """Score un lot sans le stocker : chronologie complète + alertes."""
    try:
        events = parse_records(payload.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {"timeline": _sentinel.timeline(events), "alerts": _sentinel.alerts(events)}


@app.get("/alerts")
def alerts() -> dict:
    return {"alerts": _state["alerts"]}


@app.get("/timeline")
def timeline() -> dict:
    return {"timeline": _state["timeline"]}
