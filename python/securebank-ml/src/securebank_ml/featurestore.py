"""Consumidor da feature store: pix.transfer.requested (Kafka) -> estado no Redis.

Cada evento vira uma chamada a ``features.apply`` (o mesmo código do replay offline) por
``RedisStore.apply``, que é idempotente por transfer_id. O commit do offset só acontece
depois de gravar no Redis: se o processo cair, o evento é reprocessado e a marca
``fs:seen`` evita contar duas vezes.

O evento chega em paralelo à avaliação (o core grava a outbox antes de chamar o
antifraude), então o estado de uma transação pode já estar no Redis quando ela é avaliada.
``features.compute`` ignora tudo que não é estritamente anterior, por isso o resultado é
o mesmo. O que pode faltar é o contrário: um evento anterior que ainda não chegou
(atraso do consumidor). O atraso é medido em ``featurestore.lag``.
"""

from __future__ import annotations

import logging
import os
import time
from datetime import UTC, datetime
from typing import Any

from opentelemetry import metrics, trace

from .store import RedisStore

log = logging.getLogger("securebank_ml.featurestore")
tracer = trace.get_tracer("ml-featurestore")
TOPIC = "pix.transfer.requested"


def to_request(data: dict[str, Any]) -> dict[str, Any]:
    """Dados do evento -> o formato do corpo do /fraud/evaluate que as features esperam."""
    return {
        "transfer_id": data["transfer_id"],
        "customer_id": data["customer_id"],
        "segment": data.get("segment"),
        "amount_cents": data["amount_cents"],
        "destination": {"pix_key": data["destination_pix_key"]},
        "device": {"id": data.get("device_id")},
        "geo": data.get("geo"),
        "requested_at": data["requested_at"],
    }


def run() -> None:  # pragma: no cover - laço do container
    import redis
    from confluent_kafka import Consumer, KafkaError
    from securebank_common import Envelope, EnvelopeError, context_from_headers
    from securebank_common.otel import setup
    from securebank_common.vault import VaultClient

    setup("ml-featurestore", "0.2.0")
    meter = metrics.get_meter("ml-featurestore")
    applied = meter.create_counter("featurestore.events", description="Eventos aplicados, duplicados e inválidos")
    lag = meter.create_histogram(
        "featurestore.lag", unit="s", description="Atraso entre o evento e a gravação no Redis"
    )

    secret = VaultClient().login().kv(os.environ.get("VAULT_REDIS_SECRET", "ml-featurestore/redis"))
    r = redis.Redis(
        host=secret.get("host", "redis"),
        port=int(secret.get("port", "6379")),
        password=secret["password"],
        socket_timeout=5,
    )
    store = RedisStore(r)
    consumer = Consumer(
        {
            "bootstrap.servers": os.environ.get("KAFKA_BROKERS", "kafka:9092"),
            "group.id": os.environ.get("KAFKA_GROUP", "feature-store"),
            "enable.auto.commit": False,
            "auto.offset.reset": "earliest",
        }
    )
    consumer.subscribe([TOPIC])
    log.info("feature store consumindo", extra={"topic": TOPIC})
    last_log = time.time()
    count = 0
    try:
        while True:
            msg = consumer.poll(1.0)
            if msg is None:
                continue
            if msg.error():
                if msg.error().code() != KafkaError._PARTITION_EOF:
                    log.error("kafka", extra={"erro": str(msg.error())})
                continue
            ctx = context_from_headers(msg.headers())
            with tracer.start_as_current_span("featurestore.apply", context=ctx) as span:
                try:
                    env = Envelope.from_json(TOPIC, msg.value())
                    req = to_request(env.data)
                    span.set_attribute("transfer_id", req["transfer_id"])
                    ok = store.apply(req, req["transfer_id"])
                    applied.add(1, {"result": "applied" if ok else "duplicate"})
                    occurred = datetime.fromisoformat(env.occurred_at.replace("Z", "+00:00"))
                    lag.record((datetime.now(UTC) - occurred).total_seconds())
                    count += 1
                except (EnvelopeError, KeyError, ValueError) as exc:
                    applied.add(1, {"result": "invalid"})
                    log.warning("evento inválido ignorado", extra={"erro": str(exc)})
            consumer.commit(message=msg, asynchronous=True)
            if time.time() - last_log > 60:
                log.info("feature store", extra={"eventos_no_ultimo_minuto": count})
                count, last_log = 0, time.time()
    finally:
        consumer.close()
