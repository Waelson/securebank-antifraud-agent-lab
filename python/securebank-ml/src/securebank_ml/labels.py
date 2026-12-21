"""Rotulagem (fase 3): a decisão do analista vira rótulo do dataset de treino.

    securebank-ml labels [--out /data/dataset-live.jsonl.gz] [--simulation-run-id <id>]

Lê do Kafka, desde o começo:
  * ``pix.transfer.requested`` 1.1, que leva o mesmo corpo que o antifraude recebeu
    (destino com dados do DICT e idade da conta): dá para refazer as features offline;
  * ``case.decided``: o desfecho que o analista registrou (fraude ou legítima).

Cada transferência vira uma linha no formato do dataset do simulador (o mesmo que
``securebank-ml train --dataset`` lê). O rótulo vem do analista quando houve caso decidido
e, nas demais, do cenário do simulador (``label: fraud|legit`` nos YAML). Decisões do agente
autônomo (fase 6, ator ``agent``) não viram rótulo. ``label_source``
diz de onde veio; o relatório mostra quanto o analista concordou com o cenário.

Eventos 1.0 (antes da fase 3, sem ``destination``) ficam de fora: não dá para refazer as
features que dependem da chave sem eles.
"""

from __future__ import annotations

import argparse
import gzip
import json
import logging
import os
import uuid
from collections import Counter
from pathlib import Path
from typing import Any

from .compare import scenario_labels

log = logging.getLogger("securebank_ml.labels")


def to_row(data: dict[str, Any]) -> dict[str, Any] | None:
    """Dados de pix.transfer.requested 1.1 -> linha do dataset (sem rótulo)."""
    dest = data.get("destination")
    if not dest or not dest.get("pix_key"):
        return None
    return {
        "transfer_id": data["transfer_id"],
        "customer_id": data["customer_id"],
        "account_id": data.get("source_account_id"),
        "segment": data.get("segment") or "varejo",
        "amount_cents": int(data["amount_cents"]),
        "account_created_at": data.get("account_created_at"),
        "destination": dest,
        "device": {"id": data.get("device_id")} if data.get("device_id") else None,
        "geo": data.get("geo"),
        "requested_at": data["requested_at"],
        "scenario_id": data.get("scenario_id") or "",
    }


def build(
    requested: list[dict[str, Any]],
    decided: dict[str, dict[str, Any]],
    labels: dict[str, int],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Junta transferências e decisões. Devolve as linhas (em ordem de relógio) e o relatório."""
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    skipped = Counter()
    agree = Counter()
    for data in requested:
        tid = data.get("transfer_id")
        if not tid or tid in seen:
            skipped["duplicada"] += 1
            continue
        seen.add(tid)
        row = to_row(data)
        if row is None:
            skipped["sem_destination_1.0"] += 1
            continue
        scen = labels.get(row["scenario_id"]) if row["scenario_id"] else None
        case = decided.get(tid)
        if case is not None:
            row["label"] = 1 if case.get("outcome") == "fraud" else 0
            row["label_source"] = "analista"
            row["case_id"] = case.get("case_id")
            if case.get("typology"):
                row["typology"] = case["typology"]
            if scen is not None:
                agree["concorda" if scen == row["label"] else "discorda"] += 1
        elif scen is not None:
            row["label"] = scen
            row["label_source"] = "cenario"
        else:
            skipped["sem_rotulo"] += 1
            continue
        rows.append(row)
    rows.sort(key=lambda r: r["requested_at"])
    by_source = Counter(r["label_source"] for r in rows)
    report = {
        "linhas": len(rows),
        "fraudes": sum(r["label"] for r in rows),
        "por_origem": dict(by_source),
        "decisoes_do_analista": len(decided),
        "analista_vs_cenario": dict(agree),
        "puladas": dict(skipped),
    }
    if agree:
        report["concordancia"] = agree["concorda"] / (agree["concorda"] + agree["discorda"])
    return rows, report


def write(rows: list[dict[str, Any]], out: str | Path) -> None:
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_suffix(out.suffix + ".tmp")
    with gzip.open(tmp, "wt", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False, separators=(",", ":")) + "\n")
    tmp.replace(out)


def read_kafka(
    brokers: str, run_id: str | None = None, timeout_s: float = 30
) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:  # pragma: no cover - precisa do Kafka
    from confluent_kafka import Consumer, TopicPartition

    c = Consumer(
        {
            "bootstrap.servers": brokers,
            "group.id": f"labels-{uuid.uuid4()}",
            "enable.auto.commit": False,
            "auto.offset.reset": "earliest",
        }
    )
    requested: list[dict[str, Any]] = []
    decided: dict[str, dict[str, Any]] = {}
    for topic in ("pix.transfer.requested", "case.decided"):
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
            if run_id and env.get("simulation_run_id") != run_id:
                continue
            d = env.get("data") or {}
            if topic == "case.decided":
                # Fase 6: só a decisão de uma pessoa vira rótulo. O MED automático do agente
                # não entra (o modelo não aprende com o próprio agente).
                if (env.get("actor") or {}).get("type", "human") != "human":
                    continue
                decided[d.get("transfer_id")] = d
            else:
                requested.append(d)
        c.unassign()
    c.close()
    return requested, decided


def run(args: argparse.Namespace) -> dict[str, Any]:  # pragma: no cover
    requested, decided = read_kafka(args.brokers, args.simulation_run_id)
    rows, report = build(requested, decided, scenario_labels(args.scenarios_dir))
    if rows:
        write(rows, args.out)
        report["arquivo"] = str(args.out)
    else:
        report["nota"] = "nenhuma linha rotulada: rode o simulador (eventos 1.1) e decida alguns casos"
    log.info("rotulagem", extra=report)
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return report


def add_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--out", default=os.environ.get("ML_LABELS_OUT", "/data/dataset-live.jsonl.gz"))
    p.add_argument("--simulation-run-id", default=None)
    p.add_argument("--brokers", default=os.environ.get("KAFKA_BROKERS", "kafka:9092"))
    p.add_argument("--scenarios-dir", default=os.environ.get("SCENARIOS_DIR", "/app/services/simulator/scenarios"))
