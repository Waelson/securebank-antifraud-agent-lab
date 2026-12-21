"""Worker autônomo (fase 6): idempotência, kill switch, cota, idade, DLQ e proposta."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta

import pytest
from securebank_agent import worker as wmod
from securebank_agent.config import Settings, WorkerSettings
from securebank_agent.tools import CODE_ONLY, CodeToolError
from securebank_agent.worker import DeadLetter, Quota, Worker, dead_letter, should_propose

CID = "0b9f6c1e-5d1a-4b7e-9a0e-2f1c3d4e5f60"
OUT = "1c9f6c1e-5d1a-4b7e-9a0e-2f1c3d4e5f60"


def _env(age_s: float = 1, final_status: str = "COMPLETED") -> dict:
    at = (datetime.now(UTC) - timedelta(seconds=age_s)).isoformat().replace("+00:00", "Z")
    return {"occurred_at": at, "data": {"case_id": CID, "case_number": "FR-000001", "final_status": final_status}}


class _KC:
    http = None

    async def service_token(self) -> str:
        return "tok"


class _Status:
    def __init__(self, enabled=True):
        self.value = {"enabled": enabled, "deny": [] if enabled else ["client agente-autonomo desligado (kill switch)"]}

    async def get(self):
        return self.value


class _Agent:
    def __init__(self, outs):
        self.outs = list(outs)
        self.calls = 0

    async def dossier(self, case_id, analyst, *, attach=True):
        assert analyst is None and attach
        self.calls += 1
        o = self.outs.pop(0) if len(self.outs) > 1 else self.outs[0]
        if isinstance(o, Exception):
            raise o
        return o


FRAUDE = {
    "status": "complete",
    "recommendation": "provavel_fraude",
    "confidence": 0.9,
    "content": {"resumo": "Conta laranja: chave nova com muitos pagadores."},
    "output": {"output_id": OUT},
}


class _Tools:
    """Fake do MCP: claim reserva só na primeira vez; propose devolve a fila de respostas."""

    def __init__(self, proposals=None):
        self.claimed: set[str] = set()
        self.proposals = list(proposals or [{"status": "executed", "protocolo": "MED-1", "motivos": []}])
        self.calls: list[tuple[str, dict]] = []

    async def __call__(self, server, url, case_id, token, tool, args, allow, av, pv):
        assert tool in CODE_ONLY
        self.calls.append((tool, args))
        if tool == "claim_investigation":
            if case_id in self.claimed:
                return {"claimed": False, "reason": "investigação já feita"}
            self.claimed.add(case_id)
            return {"claimed": True}
        return self.proposals.pop(0) if len(self.proposals) > 1 else self.proposals[0]


def _worker(monkeypatch, agent, tools, enabled=True, **ws):
    monkeypatch.setattr(wmod, "call_code_tool", tools)
    defaults = {"retries": 3, "backoff_s": 0, "settle_wait_s": 0, "timeout_s": 5}
    s = WorkerSettings(**{**defaults, **ws})

    async def nosleep(_):
        return None

    return Worker(Settings(), s, agent, _KC(), {}, status=_Status(enabled), sleep=nosleep)


def run(c):
    return asyncio.run(c)


def test_evento_repetido_nao_investiga_duas_vezes(monkeypatch):
    agent, tools = _Agent([FRAUDE]), _Tools()
    w = _worker(monkeypatch, agent, tools)
    first = run(w.handle(_env()))
    second = run(w.handle(_env()))
    assert first["outcome"] == "investigated" and first["med"]["status"] == "executed"
    assert second["outcome"] == "skipped" and agent.calls == 1
    assert w.stats.skipped == {"repetido": 1} and w.stats.med_executed == 1
    propose = [a for t, a in tools.calls if t == "propose_med"][0]
    assert propose["output_id"] == OUT and len(propose["justificativa"]) >= 10


def test_kill_switch_do_worker_nao_investiga(monkeypatch):
    agent, tools = _Agent([FRAUDE]), _Tools()
    w = _worker(monkeypatch, agent, tools, enabled=False)
    out = run(w.handle(_env()))
    assert out["outcome"] == "skipped" and "kill switch" in out["reason"]
    assert agent.calls == 0 and tools.calls == []


def test_evento_antigo_e_cota(monkeypatch):
    agent, tools = _Agent([FRAUDE]), _Tools()
    w = _worker(monkeypatch, agent, tools, max_age_s=60, max_per_hour=0)
    assert run(w.handle(_env(age_s=3600)))["reason"].startswith("evento com")
    assert "cota" in run(w.handle(_env()))["reason"]
    assert agent.calls == 0


def test_quota_janela_deslizante():
    now = [0.0]
    q = Quota(2, clock=lambda: now[0])
    assert q.take() and q.take() and not q.take()
    now[0] = 3601
    assert q.take() and q.remaining() == 1


def test_nao_propoe_sem_recomendacao_de_fraude(monkeypatch):
    legit = {**FRAUDE, "recommendation": "provavel_legitimo"}
    tools = _Tools()
    w = _worker(monkeypatch, _Agent([legit]), tools)
    out = run(w.handle(_env()))
    assert out["med"]["status"] == "not_proposed"
    assert [t for t, _ in tools.calls] == ["claim_investigation"]
    assert should_propose(FRAUDE, {"final_status": "REJECTED"}) is not None
    assert should_propose({**FRAUDE, "status": "incomplete"}, {}) == "dossiê incompleto"


def test_negado_pela_politica_fica_com_o_analista(monkeypatch):
    tools = _Tools([{"status": "denied", "motivos": ["valor acima do limite do agente no segmento varejo"]}])
    w = _worker(monkeypatch, _Agent([FRAUDE]), tools)
    out = run(w.handle(_env()))
    assert out["med"]["status"] == "denied" and w.stats.med_denied == 1


def test_espera_liquidacao_antes_de_desistir(monkeypatch):
    pend = {"status": "denied", "motivos": ["transferência não liquidada: não há valor a recuperar pelo MED"]}
    tools = _Tools([pend, pend, {"status": "executed", "protocolo": "MED-2", "motivos": []}])
    w = _worker(monkeypatch, _Agent([FRAUDE]), tools)
    out = run(w.handle(_env()))
    assert out["med"]["status"] == "executed"
    assert sum(1 for t, _ in tools.calls if t == "propose_med") == 3


def test_retentativas_e_dlq(monkeypatch):
    sem_anexo = {**FRAUDE, "output": None, "attach_error": "mcp-casos fora"}
    agent = _Agent([sem_anexo])
    w = _worker(monkeypatch, agent, _Tools())
    with pytest.raises(DeadLetter) as exc:
        run(w.handle(_env()))
    assert agent.calls == 3 and exc.value.attempts == 3 and w.stats.failed == 1
    dl = dead_letter(_env(), exc.value, 3)
    assert dl["event"]["data"]["case_id"] == CID and dl["attempts"] == 3


def test_retentativa_recupera(monkeypatch):
    agent = _Agent([{**FRAUDE, "output": None}, FRAUDE])
    w = _worker(monkeypatch, agent, _Tools())
    assert run(w.handle(_env()))["med"]["status"] == "executed" and agent.calls == 2


def test_claim_negado_pela_politica_nao_vai_para_dlq(monkeypatch):
    async def negado(*a, **k):
        raise CodeToolError("claim_investigation: negado pela política: client desligado", denied=True)

    w = _worker(monkeypatch, _Agent([FRAUDE]), negado)
    assert run(w.handle(_env()))["outcome"] == "skipped" and w.stats.skipped == {"negado": 1}


def test_ferramentas_de_codigo_nao_vao_ao_llm():
    assert {"attach_agent_output", "claim_investigation", "propose_med"} == CODE_ONLY
