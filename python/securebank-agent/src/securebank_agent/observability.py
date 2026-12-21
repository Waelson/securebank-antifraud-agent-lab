"""Langfuse (self-hosted, v4) no mesmo TracerProvider do OpenTelemetry.

O span do agente nasce dentro do trace da transação PIX (trace_id do caso): o mesmo
trace_id aparece no Jaeger (core, antifraude, MCP, agente), no Langfuse (LLM e ferramentas)
e na auditoria (agent.action). Tudo que vai ao Langfuse passa pela máscara de dados pessoais.
"""

from __future__ import annotations

import logging
import os
import random
from contextlib import contextmanager
from typing import Any

from opentelemetry import trace
from opentelemetry.trace import NonRecordingSpan, SpanContext, TraceFlags

from . import pii

log = logging.getLogger("securebank_agent")


def parent_context(trace_id: str | None) -> Any:
    """Contexto com um pai remoto no trace da transação (o span pai não é exportado)."""
    try:
        tid = int(trace_id or "", 16)
    except ValueError:
        return None
    if not tid:
        return None
    sc = SpanContext(
        trace_id=tid, span_id=random.getrandbits(64) or 1, is_remote=True, trace_flags=TraceFlags(TraceFlags.SAMPLED)
    )
    return trace.set_span_in_context(NonRecordingSpan(sc))


class Observability:
    def __init__(self, langfuse: Any | None = None, public_url: str = "", project_id: str = "", public_key: str = ""):
        self.langfuse = langfuse
        self.public_key = public_key
        self.public_url = public_url.rstrip("/")
        self.project_id = project_id

    @classmethod
    def setup(cls, vault: Any | None, base_url: str, tracer_provider: Any | None) -> Observability:
        public_url = os.environ.get("LANGFUSE_PUBLIC_URL", "http://localhost:3001")
        project_id = os.environ.get("LANGFUSE_PROJECT_ID", "securebank")
        if not base_url or vault is None:
            return cls(None, public_url, project_id)
        try:
            keys = vault.kv(os.environ.get("VAULT_LANGFUSE_SECRET", "agent-worker/langfuse"))
            from langfuse import Langfuse

            lf = Langfuse(
                public_key=keys["public_key"],
                secret_key=keys["secret_key"],
                base_url=base_url,
                tracer_provider=tracer_provider,
                mask=pii.langfuse_mask,
                environment="lab",
                flush_interval=2,
            )
            return cls(lf, public_url, project_id, keys["public_key"])
        except Exception as exc:  # Langfuse fora: o agente segue, só sem o trace de LLM
            log.warning("Langfuse indisponível: %s", exc)
            return cls(None, public_url, project_id)

    def callbacks(self) -> list[Any]:
        if self.langfuse is None:
            return []
        from langfuse.langchain import CallbackHandler

        return [CallbackHandler(public_key=self.public_key)]

    def trace_url(self, trace_id: str) -> str | None:
        if self.langfuse is None or not trace_id:
            return None
        return f"{self.public_url}/project/{self.project_id}/traces/{trace_id}"

    @contextmanager
    def observation(
        self,
        name: str,
        *,
        input: Any,
        user_id: str | None,
        session_id: str,
        metadata: dict[str, str],
        version: str,
        tags: list[str],
    ):
        if self.langfuse is None:
            yield None
            return
        from langfuse import propagate_attributes

        with (
            propagate_attributes(
                user_id=user_id, session_id=session_id, metadata=metadata, version=version, tags=tags, trace_name=name
            ),
            self.langfuse.start_as_current_observation(
                as_type="agent", name=name, input=pii.redact(input)[0], version=version
            ) as obs,
        ):
            yield obs

    def flush(self) -> None:
        if self.langfuse is not None:
            self.langfuse.flush()
