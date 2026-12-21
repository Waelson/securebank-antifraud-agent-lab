"""Worker autônomo (fase 6): investiga cada caso aberto e propõe o MED quando cabe.

    case.opened -> kill switch (status do mcp-casos, cache curto) -> idade do evento -> cota
               -> claim_investigation (case_id + versão do agente: evento repetido não
                  investiga duas vezes) -> dossiê (o mesmo laço do agente assistido, com o
                  token do client agente-autonomo) -> propose_med (mcp-med)
               -> retentativas com backoff -> dlq.agente

O worker NÃO decide o MED. Ele só propõe, com o output_id do dossiê anexado; quem decide é o
serviço de execução do MED, pela política med.autonomia, com os fatos das fontes oficiais
(limites de valor por segmento, confiança composta, limite diário, kill switch). Proposta
negada deixa o caso na fila do analista com o motivo.

Ferramentas de código (claim, attach, propose) nunca são entregues ao LLM.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections import deque
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import httpx

from . import AGENT_VERSION, prompts
from .agent import AgentError, Investigador
from .config import Settings, WorkerSettings
from .identity import Keycloak
from .tools import CLAIM_TOOL, PROPOSE_TOOL, AllowlistError, CodeToolError, call_code_tool

log = logging.getLogger("securebank_agent.worker")

NOT_SETTLED = "não liquidada"


class Retryable(RuntimeError):
    """Falha transitória: vale tentar de novo (MCP fora, anexo recusado, tempo esgotado)."""


@dataclass
class Stats:
    started_at: str = field(default_factory=lambda: _now())
    received: int = 0
    investigated: int = 0
    proposed: int = 0
    med_executed: int = 0
    med_denied: int = 0
    failed: int = 0
    dlq: int = 0
    skipped: dict[str, int] = field(default_factory=dict)
    last_event_at: str | None = None
    last_error: str | None = None
    last_cases: deque[dict[str, Any]] = field(default_factory=lambda: deque(maxlen=20))

    def skip(self, reason: str) -> None:
        self.skipped[reason] = self.skipped.get(reason, 0) + 1

    def public(self) -> dict[str, Any]:
        return {
            "started_at": self.started_at,
            "received": self.received,
            "investigated": self.investigated,
            "proposed": self.proposed,
            "med_executed": self.med_executed,
            "med_denied": self.med_denied,
            "failed": self.failed,
            "dlq": self.dlq,
            "skipped": dict(self.skipped),
            "last_event_at": self.last_event_at,
            "last_error": self.last_error,
            "last_cases": list(self.last_cases),
        }


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def event_age_s(occurred_at: str, now: float | None = None) -> float:
    ts = datetime.fromisoformat(occurred_at.replace("Z", "+00:00")).timestamp()
    return (now if now is not None else time.time()) - ts


class Quota:
    """Investigações por hora (janela deslizante): uma enxurrada de casos não vira uma conta de LLM."""

    def __init__(self, per_hour: int, clock: Callable[[], float] = time.monotonic):
        self.per_hour, self.clock = per_hour, clock
        self.used: deque[float] = deque()

    def take(self) -> bool:
        now = self.clock()
        while self.used and now - self.used[0] >= 3600:
            self.used.popleft()
        if len(self.used) >= self.per_hour:
            return False
        self.used.append(now)
        return True

    def remaining(self) -> int:
        now = self.clock()
        return self.per_hour - sum(1 for t in self.used if now - t < 3600)


class Status:
    """Kill switch do worker: ``GET /mcp/status`` do mcp-casos com o token do worker.

    A política mcp.ferramentas responde pelo client (``clientes.agente-autonomo.habilitado``).
    Cache curto (5 s) e fail-closed: sem resposta, o worker não investiga.
    """

    def __init__(self, url: str, token: Callable[[], Awaitable[str]], ttl_s: float, http: httpx.AsyncClient):
        self.url, self.token, self.ttl_s, self.http = url.rstrip("/"), token, ttl_s, http
        self.value: dict[str, Any] = {"enabled": False, "deny": ["status ainda não consultado"]}
        self.at = 0.0

    async def get(self) -> dict[str, Any]:
        now = time.monotonic()
        if now - self.at < self.ttl_s:
            return self.value
        try:
            r = await self.http.get(
                f"{self.url}/mcp/status", headers={"Authorization": f"Bearer {await self.token()}"}, timeout=5
            )
            r.raise_for_status()
            self.value = r.json()
        except Exception as exc:
            self.value = {"enabled": False, "deny": [f"status indisponível: {type(exc).__name__}"]}
        self.at = now
        return self.value


class Worker:
    def __init__(
        self,
        settings: Settings,
        ws: WorkerSettings,
        agent: Investigador,
        keycloak: Keycloak,
        allow: dict[str, dict[str, str]],
        status: Status | None = None,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ):
        self.s, self.ws, self.agent, self.kc, self.allow = settings, ws, agent, keycloak, allow
        self.stats = Stats()
        self.quota = Quota(ws.max_per_hour)
        self.status = status or Status(
            settings.mcp_urls["mcp-casos"], keycloak.service_token, ws.status_ttl_s, keycloak.http
        )
        self.sleep = sleep
        self.running = False

    # ------------------------------------------------------------ um evento

    async def handle(self, env: dict[str, Any]) -> dict[str, Any]:
        """Trata um case.opened e devolve o desfecho (gravado nas métricas)."""
        data = env.get("data") or {}
        case_id = data["case_id"]
        self.stats.received += 1
        self.stats.last_event_at = _now()
        out = await self._handle(env, data, case_id)
        out.update({"case_id": case_id, "case_number": data.get("case_number"), "at": _now()})
        self.stats.last_cases.appendleft(out)
        return out

    async def _handle(self, env: dict[str, Any], data: dict[str, Any], case_id: str) -> dict[str, Any]:
        st = await self.status.get()
        if not st.get("enabled"):
            self.stats.skip("desligado")
            return {"outcome": "skipped", "reason": "worker desligado: " + "; ".join(st.get("deny") or [])}
        try:
            age = event_age_s(env["occurred_at"])
        except (KeyError, ValueError):
            age = 0.0
        if age > self.ws.max_age_s:
            self.stats.skip("evento_antigo")
            return {"outcome": "skipped", "reason": f"evento com {age:.0f} s, acima de {self.ws.max_age_s:.0f} s"}
        if not self.quota.take():
            self.stats.skip("cota")
            return {"outcome": "skipped", "reason": f"cota de {self.ws.max_per_hour} investigações por hora"}

        token = await self.kc.service_token()
        try:
            claim = await self._code("mcp-casos", self.s.mcp_urls["mcp-casos"], case_id, token, CLAIM_TOOL, {})
        except CodeToolError as exc:
            if not exc.denied:
                raise
            self.stats.skip("negado")  # kill switch virou entre o status e a reserva
            return {"outcome": "skipped", "reason": str(exc)}
        if not claim.get("claimed"):
            self.stats.skip("repetido")
            return {"outcome": "skipped", "reason": claim.get("reason") or "investigação já reservada"}

        last: Exception | None = None
        for attempt in range(1, self.ws.retries + 1):
            try:
                return await asyncio.wait_for(self._investigate(case_id, data), timeout=self.ws.timeout_s)
            except (Retryable, TimeoutError, httpx.HTTPError, OSError) as exc:
                last = exc
                log.warning("worker: caso %s, tentativa %d falhou: %s", case_id, attempt, exc)
                if attempt < self.ws.retries:
                    await self.sleep(self.ws.backoff_s * 2 ** (attempt - 1))
        self.stats.failed += 1
        self.stats.last_error = f"{type(last).__name__}: {last}"[:300]
        raise DeadLetter(str(last), attempts=self.ws.retries)

    async def _investigate(self, case_id: str, data: dict[str, Any]) -> dict[str, Any]:
        try:
            out = await self.agent.dossier(case_id, None, attach=True)
        except AgentError as exc:
            if exc.status >= 500:
                raise Retryable(str(exc)) from exc
            raise
        if not out.get("output"):
            raise Retryable(f"dossiê não anexado: {out.get('attach_error') or 'sem resposta'}")
        self.stats.investigated += 1
        output_id = out["output"].get("output_id")
        res: dict[str, Any] = {
            "outcome": "investigated",
            "status": out.get("status"),
            "recommendation": out.get("recommendation"),
            "confidence": out.get("confidence"),
            "output_id": output_id,
            "med": None,
        }
        why = should_propose(out, data)
        if why:
            res["med"] = {"status": "not_proposed", "reason": why}
            return res
        resumo = str((out.get("content") or {}).get("resumo") or "")
        justificativa = (resumo if len(resumo) >= 10 else "Dossiê do agente recomenda fraude.")[:1000]
        res["med"] = await self._propose(case_id, output_id, justificativa)
        return res

    async def _propose(self, case_id: str, output_id: str, justificativa: str) -> dict[str, Any]:
        """Propõe o MED. Transferência ainda não liquidada no SPI: espera e tenta de novo."""
        r: dict[str, Any] = {}
        for i in range(self.ws.settle_retries + 1):
            token = await self.kc.service_token()
            r = await self._code(
                "mcp-med",
                self.s.med_url,
                case_id,
                token,
                PROPOSE_TOOL,
                {"output_id": output_id, "justificativa": justificativa},
            )
            motivos = r.get("motivos") or []
            pending = r.get("status") == "denied" and len(motivos) == 1 and NOT_SETTLED in motivos[0]
            if pending and i < self.ws.settle_retries:
                await self.sleep(self.ws.settle_wait_s)
                continue
            break
        self.stats.proposed += 1
        if r.get("status") == "executed":
            self.stats.med_executed += 1
        else:
            self.stats.med_denied += 1
        return {
            "status": r.get("status"),
            "protocolo": r.get("protocolo"),
            "motivos": r.get("motivos") or [],
            "revisao_politica": r.get("revisao_politica"),
        }

    async def _code(
        self, server: str, url: str, case_id: str, token: str, tool: str, args: dict[str, Any]
    ) -> dict[str, Any]:
        try:
            return await call_code_tool(
                server, url, case_id, token, tool, args, self.allow, AGENT_VERSION, prompts.DOSSIE_VERSION
            )
        except AllowlistError:
            raise  # ferramenta alterada no servidor: precisa de revisão humana, não de retentativa
        except CodeToolError as exc:
            if exc.denied:
                raise  # política negou: não adianta repetir
            raise Retryable(str(exc)) from exc
        except (httpx.HTTPError, OSError) as exc:
            raise Retryable(f"{server} indisponível: {exc}") from exc
        except Exception as exc:  # erro de transporte do cliente MCP (ExceptionGroup do anyio)
            if isinstance(exc, (PermissionError, ValueError)):
                raise
            raise Retryable(f"{server}: {type(exc).__name__}: {exc}") from exc

    # ------------------------------------------------------------ laço do Kafka

    def run(self) -> None:  # pragma: no cover - laço do container
        asyncio.run(self._run())

    async def _run(self) -> None:  # pragma: no cover - laço do container
        from confluent_kafka import Consumer, KafkaError, Producer
        from opentelemetry import trace
        from securebank_common import context_from_headers, headers_with_traceparent

        tracer = trace.get_tracer("agente.worker")
        consumer = Consumer(
            {
                "bootstrap.servers": self.ws.brokers,
                "group.id": self.ws.group,
                "enable.auto.commit": False,
                "auto.offset.reset": "latest",
                # Uma investigação leva até 2 min; o padrão (5 min) já cobre, com folga explícita.
                "max.poll.interval.ms": 600_000,
            }
        )
        producer = Producer({"bootstrap.servers": self.ws.brokers, "enable.idempotence": True})
        consumer.subscribe([self.ws.topic])
        self.running = True
        log.info("worker do agente consumindo %s (grupo %s)", self.ws.topic, self.ws.group)
        try:
            while True:
                msg = await asyncio.to_thread(consumer.poll, 1.0)
                if msg is None:
                    continue
                if msg.error():
                    if msg.error().code() != KafkaError._PARTITION_EOF:
                        log.error("kafka: %s", msg.error())
                    continue
                ctx = context_from_headers(msg.headers())
                try:
                    env = json.loads(msg.value())
                    case_id = (env.get("data") or {})["case_id"]
                except (ValueError, KeyError, TypeError) as exc:
                    self.stats.skip("invalido")
                    log.warning("worker: evento inválido ignorado: %s", exc)
                    consumer.commit(message=msg, asynchronous=False)
                    continue
                with tracer.start_as_current_span("agente.worker.case_opened", context=ctx) as span:
                    span.set_attribute("case_id", case_id)
                    try:
                        out = await self.handle(env)
                        span.set_attribute("agent.worker.outcome", out.get("outcome", ""))
                        log.info("worker: %s", json.dumps(out, ensure_ascii=False, default=str)[:500])
                    except Exception as exc:
                        attempts = exc.attempts if isinstance(exc, DeadLetter) else 1
                        if not isinstance(exc, DeadLetter):
                            self.stats.failed += 1
                            self.stats.last_error = f"{type(exc).__name__}: {exc}"[:300]
                        log.error("worker: caso %s para a DLQ: %s", case_id, exc)
                        dl = dead_letter(env, exc, attempts)
                        producer.produce(
                            self.ws.dlq_topic,
                            key=case_id,
                            value=json.dumps(dl, ensure_ascii=False).encode(),
                            headers=headers_with_traceparent(),
                        )
                        producer.flush(10)
                        self.stats.dlq += 1
                consumer.commit(message=msg, asynchronous=False)
        finally:
            self.running = False
            consumer.close()

    def public(self) -> dict[str, Any]:
        st = self.status.value
        return {
            "running": self.running,
            "agent_version": AGENT_VERSION,
            "enabled": bool(st.get("enabled")),
            "deny": st.get("deny") or [],
            "policy_revision": st.get("policy_revision"),
            "quota": {"per_hour": self.ws.max_per_hour, "remaining": self.quota.remaining()},
            "limits": {"timeout_s": self.ws.timeout_s, "max_age_s": self.ws.max_age_s, "retries": self.ws.retries},
            **self.stats.public(),
        }


class DeadLetter(RuntimeError):
    def __init__(self, message: str, attempts: int):
        super().__init__(message)
        self.attempts = attempts


def should_propose(out: dict[str, Any], data: dict[str, Any]) -> str | None:
    """Motivo para NÃO propor o MED (None = propõe e deixa a política decidir)."""
    if out.get("status") != "complete":
        return "dossiê incompleto"
    if out.get("recommendation") != "provavel_fraude":
        return f"recomendação {out.get('recommendation')}"
    if data.get("final_status") == "REJECTED":
        return "transferência rejeitada: não há valor a recuperar"
    return None


def dead_letter(env: dict[str, Any], exc: BaseException, attempts: int) -> dict[str, Any]:
    """Mensagem da dlq.agente: o evento original e o motivo (tópico sem schema no registry)."""
    return {
        "failed_at": _now(),
        "consumer": "agente-worker",
        "agent_version": AGENT_VERSION,
        "attempts": attempts,
        "error": f"{type(exc).__name__}: {exc}"[:500],
        "event": env,
    }
