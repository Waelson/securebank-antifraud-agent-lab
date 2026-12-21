"""Comparador champion × challenger no tráfego de uma execução do simulador.

    securebank-ml compare --simulation-run-id <id> [--bands services/fraud/bands.json]

Lê do Kafka os ``fraud.evaluated`` da execução (score do champion e ``shadow_score`` do
challenger) e os ``pix.transfer.decided`` (que trazem o ``scenario_id``). O rótulo vem do
catálogo de cenários do simulador (``label: fraud|legit`` nos YAML). Calcula, para os dois
modelos e com as mesmas faixas, AUC-PR, alertas, recall e concordância das decisões, e
registra uma run no experimento ``antifraude-comparacao`` do MLflow.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import uuid
from pathlib import Path
from typing import Any

import numpy as np

from .metrics import average_precision, decide

log = logging.getLogger("securebank_ml.compare")


def scenario_labels(directory: str | Path) -> dict[str, int]:
    labels = {"trafego-normal": 0}
    for f in Path(directory).glob("*.yaml"):
        sid, lab = None, None
        for line in f.read_text().splitlines():
            if line.startswith("id:"):
                sid = line.split(":", 1)[1].strip()
            elif line.startswith("label:"):
                lab = line.split(":", 1)[1].strip()
        if sid and lab:
            labels[sid] = 1 if lab == "fraud" else 0
    return labels


def read_run(
    brokers: str, run_id: str, timeout_s: float = 30
) -> tuple[dict[str, dict], dict[str, str]]:  # pragma: no cover
    from confluent_kafka import Consumer, TopicPartition

    c = Consumer(
        {
            "bootstrap.servers": brokers,
            "group.id": f"compare-{uuid.uuid4()}",
            "enable.auto.commit": False,
            "auto.offset.reset": "earliest",
        }
    )
    evaluated: dict[str, dict] = {}
    scenario: dict[str, str] = {}
    for topic in ("fraud.evaluated", "pix.transfer.decided"):
        md = c.list_topics(topic, timeout=10).topics[topic]
        parts = [TopicPartition(topic, p, 0) for p in md.partitions]
        ends = {p.partition: c.get_watermark_offsets(p, timeout=10)[1] for p in parts}
        c.assign(parts)
        done = {p for p, end in ends.items() if end == 0}
        while len(done) < len(ends):
            msg = c.poll(timeout_s)
            if msg is None:
                break
            if msg.error():
                continue
            if msg.offset() + 1 >= ends[msg.partition()]:
                done.add(msg.partition())
            env = json.loads(msg.value())
            if env.get("simulation_run_id") != run_id:
                continue
            d = env["data"]
            if topic == "fraud.evaluated":
                evaluated[d["transfer_id"]] = d
            elif d.get("scenario_id"):
                scenario[d["transfer_id"]] = d["scenario_id"]
        c.unassign()
    c.close()
    return evaluated, scenario


def compare(
    evaluated: dict[str, dict], scenario: dict[str, str], labels: dict[str, int], bands: dict[str, dict[str, float]]
) -> dict[str, Any]:
    rows = [
        (d, scenario[t])
        for t, d in evaluated.items()
        if t in scenario and d.get("shadow_score") is not None and scenario[t] in labels
    ]
    if not rows:
        return {"transfers": 0, "nota": "sem avaliações com shadow_score nesta execução (há challenger?)"}
    y = np.asarray([labels[s] for _, s in rows])
    seg = np.asarray([d["segment"] for d, _ in rows])
    champ = np.asarray([d["score"] for d, _ in rows])
    chall = np.asarray([d["shadow_score"] for d, _ in rows])
    rules = np.asarray([bool(d.get("rules_hit")) for d, _ in rows])
    out: dict[str, Any] = {
        "transfers": len(rows),
        "frauds": int(y.sum()),
        "champion_version": rows[0][0].get("model_version"),
    }
    decisions = {}
    for name, s in (("champion", champ), ("challenger", chall)):
        dec = np.where(rules, "BLOCKED", decide(s, seg, bands))
        decisions[name] = dec
        stop = np.isin(dec, ["STEP_UP", "BLOCKED"])
        out[name] = {
            "aucpr": average_precision(y, s) if 0 < y.sum() < len(y) else None,
            "alert_rate": float(np.mean(dec != "APPROVED")),
            "recall_stop": float(stop[y == 1].mean()) if y.sum() else None,
            "legit_stop_rate": float(stop[y == 0].mean()) if (y == 0).any() else None,
        }
    out["decision_agreement"] = float(np.mean(decisions["champion"] == decisions["challenger"]))
    return out


def run(args: argparse.Namespace) -> dict[str, Any]:  # pragma: no cover
    bands = json.loads(Path(args.bands).read_text())["segments"]
    evaluated, scenario = read_run(args.brokers, args.simulation_run_id)
    res = compare(evaluated, scenario, scenario_labels(args.scenarios_dir), bands)
    res["simulation_run_id"] = args.simulation_run_id
    if not args.no_mlflow and res.get("transfers"):
        import mlflow

        mlflow.set_tracking_uri(args.tracking_uri)
        mlflow.set_experiment("antifraude-comparacao")
        with mlflow.start_run(run_name=f"comparacao-{args.simulation_run_id[:8]}"):
            mlflow.log_params({"simulation_run_id": args.simulation_run_id, "champion": res.get("champion_version")})
            flat = {f"{m}_{k}": v for m in ("champion", "challenger") for k, v in res[m].items() if v is not None}
            mlflow.log_metrics({**flat, "decision_agreement": res["decision_agreement"], "transfers": res["transfers"]})
            mlflow.log_dict(res, "comparacao.json")
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return res


def add_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--simulation-run-id", required=True)
    p.add_argument("--bands", default=os.environ.get("FRAUD_BANDS_FILE", "services/fraud/bands.json"))
    p.add_argument("--scenarios-dir", default=os.environ.get("SCENARIOS_DIR", "services/simulator/scenarios"))
    p.add_argument("--brokers", default=os.environ.get("KAFKA_BROKERS", "kafka:9092"))
    p.add_argument("--tracking-uri", default=os.environ.get("MLFLOW_TRACKING_URI", "http://mlflow:5000"))
    p.add_argument("--no-mlflow", action="store_true")
