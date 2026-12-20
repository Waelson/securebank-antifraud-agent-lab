"""Envelope comum dos eventos (contracts/events/envelope.schema.json).

Os schemas são lidos de ``contracts/events`` do repositório (ou de SECUREBANK_CONTRACTS_DIR
dentro das imagens), os mesmos registrados no Schema Registry e embutidos nos binários Go.
"""

from __future__ import annotations

import json
import os
import uuid
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker
from opentelemetry import context as otel_context
from opentelemetry.propagate import extract, inject
from referencing import Registry, Resource

from .otel import current_trace_id

BASE_URL = "https://securebank.local/contracts/events/"


class EnvelopeError(ValueError):
    """Evento fora do contrato."""


def contracts_dir() -> Path:
    env = os.environ.get("SECUREBANK_CONTRACTS_DIR")
    if env:
        return Path(env)
    for parent in Path(__file__).resolve().parents:
        cand = parent / "contracts" / "events"
        if cand.is_dir():
            return cand
    raise FileNotFoundError("contracts/events não encontrado; defina SECUREBANK_CONTRACTS_DIR")


@lru_cache(maxsize=1)
def _registry() -> tuple[Registry, dict[str, str]]:
    base = contracts_dir()
    registry: Registry = Registry()
    for f in base.glob("*.json"):
        registry = registry.with_resource(BASE_URL + f.name, Resource.from_contents(json.loads(f.read_text())))
    # tópico -> arquivo de schema, a partir do catálogo (leitura simples do YAML)
    by_topic: dict[str, str] = {}
    current = None
    for line in (base / "topics.yaml").read_text().splitlines():
        s = line.strip()
        if s.startswith("- name:"):
            current = s.split(":", 1)[1].strip()
        elif s.startswith("schema:") and current:
            val = s.split(":", 1)[1].split("#")[0].strip()
            if val and val != "null":
                by_topic[current] = val
    return registry, by_topic


def validate(topic: str, event: dict[str, Any]) -> None:
    registry, by_topic = _registry()
    schema_file = by_topic.get(topic, "envelope.schema.json")
    schema = registry.contents(BASE_URL + schema_file)
    validator = Draft202012Validator(schema, registry=registry, format_checker=FormatChecker())
    errors = sorted(validator.iter_errors(event), key=lambda e: list(e.path))
    if errors:
        msgs = "; ".join(f"{'/'.join(map(str, e.path)) or '(raiz)'}: {e.message}" for e in errors)
        raise EnvelopeError(f"evento inválido para {topic}: {msgs}")


@dataclass
class Actor:
    type: str  # human, agent, agent_on_behalf_of_human, service
    id: str
    acting_for: str | None = None
    version: str | None = None


@dataclass
class Envelope:
    event_type: str
    producer: str
    data: dict[str, Any]
    schema_version: str = "1.0"
    event_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    occurred_at: str = field(
        default_factory=lambda: datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    )
    trace_id: str = field(default_factory=current_trace_id)
    simulation_run_id: str | None = None
    actor: Actor | None = None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        if self.actor is None:
            d.pop("actor")
        else:
            d["actor"] = {k: v for k, v in d["actor"].items() if v is not None}
        return d

    def to_json(self, topic: str) -> bytes:
        d = self.to_dict()
        validate(topic, d)
        return json.dumps(d, ensure_ascii=False, separators=(",", ":")).encode()

    @classmethod
    def from_json(cls, topic: str, raw: bytes | str) -> Envelope:
        d = json.loads(raw)
        validate(topic, d)
        actor = Actor(**d["actor"]) if d.get("actor") else None
        return cls(
            event_type=d["event_type"], producer=d["producer"], data=d["data"],
            schema_version=d["schema_version"], event_id=d["event_id"], occurred_at=d["occurred_at"],
            trace_id=d["trace_id"], simulation_run_id=d.get("simulation_run_id"), actor=actor,
        )


def headers_with_traceparent(headers: Iterable[tuple[str, bytes]] | None = None) -> list[tuple[str, bytes]]:
    """Headers do Kafka com o traceparent do contexto atual."""
    carrier: dict[str, str] = {}
    inject(carrier)
    out = [(k, v) for k, v in (headers or []) if k not in carrier]
    out.extend((k, v.encode()) for k, v in carrier.items())
    return out


def context_from_headers(headers: Iterable[tuple[str, bytes | None]] | None) -> otel_context.Context:
    """Contexto de trace a partir dos headers de uma mensagem do Kafka."""
    carrier = {k: (v.decode() if isinstance(v, bytes) else (v or "")) for k, v in (headers or [])}
    return extract(carrier)
