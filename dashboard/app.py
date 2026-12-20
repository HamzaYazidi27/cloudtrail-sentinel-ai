"""Dashboard Streamlit : chronologie, alertes et justification.

Lancement : streamlit run dashboard/app.py
Démo de soutenance : bouton « Activité normale » puis bouton
« Changement de privilèges » — les alertes apparaissent avec leur analyse.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from cloudtrail_sentinel.models import parse_records  # noqa: E402
from cloudtrail_sentinel.pipeline import Sentinel  # noqa: E402

st.set_page_config(page_title="CloudTrail Sentinel", layout="wide")


@st.cache_resource(show_spinner="Entraînement du détecteur sur le corpus de laboratoire…")
def get_sentinel() -> Sentinel:
    sentinel = Sentinel(seed=42)
    sentinel.train()
    return sentinel


def load_demo(name: str) -> list:
    payload = json.loads((ROOT / "data" / name).read_text(encoding="utf-8"))
    return parse_records(payload)


st.title("CloudTrail Sentinel")
st.caption("Détection d'anomalies IAM sur journaux AWS CloudTrail fictifs — "
           "règles heuristiques + Isolation Forest + Random Forest, fusion hybride.")

sentinel = get_sentinel()

with st.sidebar:
    st.header("Importer des événements")
    if st.button("1. Activité normale (démo)"):
        st.session_state["events"] = load_demo("demo_normal.json")
    if st.button("2. Changement de privilèges (démo)"):
        st.session_state["events"] = load_demo("demo_changement_privileges.json")
    uploaded = st.file_uploader("…ou un fichier CloudTrail JSON", type="json")
    if uploaded is not None:
        try:
            st.session_state["events"] = parse_records(json.load(uploaded))
        except ValueError as exc:
            st.error(str(exc))
    st.divider()
    st.metric("Seuil d'alerte hybride (validation)",
              sentinel.thresholds.get("hybride", "—"))

events = st.session_state.get("events")
if not events:
    st.info("Importez une activité normale, puis la séquence de changement de "
            "privilèges, pour voir les alertes et leur analyse.")
else:
    timeline = pd.DataFrame(sentinel.timeline(events))
    alerts = sentinel.alerts(events)

    col1, col2, col3 = st.columns(3)
    col1.metric("Événements", len(timeline))
    col2.metric("Alertes", len(alerts))
    col3.metric("Alertes critiques",
                sum(1 for a in alerts if a["severity"] == "critique"))

    st.subheader("Chronologie et score de risque")
    st.line_chart(timeline.set_index("eventTime")["score_final"])
    st.dataframe(timeline, use_container_width=True)

    st.subheader("Alertes et justification")
    if not alerts:
        st.success("Aucune alerte : activité dans les habitudes connues.")
    for alert in alerts:
        with st.expander(
                f"{alert['severity'].upper()} — {alert['eventName']} par "
                f"{alert['identity']} (score {alert['score_final']}/100)"):
            st.write(f"**Heure :** {alert['eventTime']} · "
                     f"**IP :** {alert['sourceIPAddress']} · "
                     f"**Région :** {alert['awsRegion']}")
            st.write(f"**Scores :** règles {alert['score_rules']} · "
                     f"IA {alert['score_ml']} · final {alert['score_final']}")
            st.write("**Indices d'investigation :**")
            for reason in alert["justification"]:
                st.write(f"- {reason}")

results_path = ROOT / "results" / "evaluation.json"
if results_path.exists():
    st.divider()
    st.subheader("Évaluation sur le jeu de test (mesurée, seed 42)")
    results = json.loads(results_path.read_text(encoding="utf-8"))
    rows = []
    for approach, metrics in results["approches"].items():
        rows.append({
            "approche": approach,
            "seuil": metrics["seuil"],
            "précision": metrics["precision_evenement"],
            "recall": metrics["recall_evenement"],
            "F1": metrics["f1_evenement"],
            "recall escalade": metrics["recall_par_scenario"]["escalade_privileges"],
            "recall persistance": metrics["recall_par_scenario"]["persistance_backdoor"],
            "recall recon/évasion": metrics["recall_par_scenario"]["reconnaissance_evasion"],
            "faux positifs": metrics["faux_positifs_total"],
            "délai médian (min)": metrics["delai_detection_median_minutes"],
        })
    st.dataframe(pd.DataFrame(rows), use_container_width=True)
    st.caption("Données simulées : ces chiffres valident la méthode en laboratoire, "
               "ils ne prouvent pas une généralisation au vrai cloud.")
