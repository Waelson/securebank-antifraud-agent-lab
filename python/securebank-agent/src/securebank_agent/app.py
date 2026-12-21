"""API do agente assistido, chamada pela UI de análise (via BFF) com o token do analista.

    POST /agent/cases/{case_id}/dossier   monta o dossiê e anexa ao caso
    POST /agent/cases/{case_id}/chat      {"pergunta": "...", "historico": [{"pergunta","resposta"}]}
    GET  /agent/worker                    estado e métricas do worker autônomo (fase 6)
    GET  /healthz | /readyz

O analista só alcança casos do próprio segmento: quem confere é a política mcp.ferramentas
nos servidores MCP, com o token trocado (agente-assistente em nome do analista).
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Path
from pydantic import BaseModel, ConfigDict, Field

from . import AGENT_VERSION
from .agent import AgentError, Investigador, Turn
from .identity import Analyst

log = logging.getLogger("securebank_agent")
UUID_RE = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"


class TurnIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    pergunta: str = Field(max_length=2000)
    resposta: str = Field(max_length=4000)


class ChatIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    pergunta: str = Field(min_length=1, max_length=2000)
    historico: list[TurnIn] = Field(default_factory=list, max_length=4)


def create_app(agent: Investigador, verify: Any, ready: Any = lambda: True, worker: Any = None) -> FastAPI:
    app = FastAPI(title="Agente assistido", version=AGENT_VERSION, docs_url=None, redoc_url=None)

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz")
    def readyz() -> dict[str, str]:
        if not ready():
            raise HTTPException(503, "iniciando")
        return {"status": "ok"}

    async def guarded(coro: Any) -> dict[str, Any]:
        try:
            return await coro
        except AgentError as exc:
            raise HTTPException(exc.status, str(exc)) from exc

    @app.post("/agent/cases/{case_id}/dossier")
    async def dossier(
        case_id: str = Path(pattern=UUID_RE),
        analyst: Analyst = Depends(verify),  # noqa: B008 - padrão do FastAPI
    ) -> dict[str, Any]:
        return await guarded(agent.dossier(case_id, analyst))

    @app.post("/agent/cases/{case_id}/chat")
    async def chat(
        body: ChatIn,
        case_id: str = Path(pattern=UUID_RE),
        analyst: Analyst = Depends(verify),  # noqa: B008 - padrão do FastAPI
    ) -> dict[str, Any]:
        hist = [Turn(t.pergunta, t.resposta) for t in body.historico]
        return await guarded(agent.chat(case_id, body.pergunta, analyst, hist))

    @app.get("/agent/worker")
    def worker_status(analyst: Analyst = Depends(verify)) -> dict[str, Any]:  # noqa: B008 - padrão do FastAPI
        if worker is None:
            return {"configured": False, "running": False, "enabled": False}
        return {"configured": True, **worker.public()}

    return app
