"""Orquestração do agente investigador (fase 5: assistido, só leitura, sem autonomia).

    dossiê: preflight -> span no trace da transação -> MCP (allowlist) -> create_agent
            (ToolStrategy + limites) -> guarda de PII -> validador de citações -> attach
    chat:   o mesmo laço, com a pergunta do analista e saída RespostaChat

Nada do que o LLM escreve vai para o caso sem passar pela guarda de dados pessoais e pelo
validador de citações. O anexo ao caso é feito pelo código (attach_agent_output), nunca pelo
modelo: a ferramenta nem é entregue a ele.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from langchain_core.messages import AIMessage, BaseMessage, HumanMessage
from opentelemetry import trace

from . import AGENT_VERSION, citations, pii, prompts
from .config import Settings
from .identity import Analyst, Keycloak
from .llm import build_model
from .observability import Observability, parent_context
from .schemas import Dossie, RespostaChat
from .tools import open_toolbox, preflight

log = logging.getLogger("securebank_agent")
tracer = trace.get_tracer("agente")


class AgentError(RuntimeError):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


@dataclass
class Turn:
    pergunta: str
    resposta: str


class Investigador:
    def __init__(
        self,
        settings: Settings,
        keycloak: Keycloak,
        openai_key: Callable[[], str],
        allow: dict[str, dict[str, str]],
        obs: Observability | None = None,
    ):
        self.s = settings
        self.kc = keycloak
        self.openai_key = openai_key
        self.allow = allow
        self.obs = obs or Observability()

    async def _token(self, analyst: Analyst | None) -> str:
        try:
            return await (self.kc.exchange(analyst.token) if analyst else self.kc.service_token())
        except PermissionError as exc:
            raise AgentError(403, str(exc)) from exc

    async def dossier(
        self, case_id: str, analyst: Analyst | None, *, attach: bool = True, link_transaction_trace: bool = True
    ) -> dict[str, Any]:
        return await self._run("dossier", case_id, analyst, attach=attach, link=link_transaction_trace)

    async def chat(
        self,
        case_id: str,
        question: str,
        analyst: Analyst | None,
        history: list[Turn] | None = None,
        *,
        attach: bool = True,
        link_transaction_trace: bool = True,
    ) -> dict[str, Any]:
        question, n = pii.redact_text(question.strip())
        if not question:
            raise AgentError(400, "pergunta vazia")
        return await self._run(
            "chat",
            case_id,
            analyst,
            question=question,
            history=history or [],
            attach=attach,
            pii_in=n,
            link=link_transaction_trace,
        )

    async def _run(
        self,
        kind: str,
        case_id: str,
        analyst: Analyst | None,
        *,
        question: str | None = None,
        history: list[Turn] | None = None,
        attach: bool = True,
        pii_in: int = 0,
        link: bool = True,
    ) -> dict[str, Any]:
        """``link=False`` (avaliação): o span fica no trace atual (o item do experimento no Langfuse)."""
        prompt_version = prompts.DOSSIE_VERSION if kind == "dossier" else prompts.CHAT_VERSION
        token = await self._token(analyst)
        try:
            pre = await preflight(case_id, token, self.s.mcp_urls, AGENT_VERSION, prompt_version)
        except PermissionError as exc:
            raise AgentError(403, str(exc)) from exc
        except Exception as exc:
            raise AgentError(502, f"servidor MCP indisponível: {exc}") from exc
        caso = pre.get("caso") or {}
        trace_id = caso.get("trace_id") or ""
        model, model_name = build_model(self.s.llm_provider, self.s.model, self.openai_key)
        attrs = {
            "case_id": case_id,
            "case_number": caso.get("numero", ""),
            "agent.kind": kind,
            "agent.version": AGENT_VERSION,
            "agent.prompt_version": prompt_version,
            "agent.model": model_name,
            "agent.mode": "em_nome_do_analista" if analyst else "proprio",
        }
        with (
            tracer.start_as_current_span(
                f"agente.{kind}", context=parent_context(trace_id) if link else None, attributes=attrs
            ) as span,
            self.obs.observation(
                f"agente.{kind}",
                input={"caso": caso.get("numero"), "pergunta": question},
                user_id=analyst.username if analyst else None,
                session_id=caso.get("numero", case_id),
                metadata={k.replace(".", "_"): str(v) for k, v in attrs.items()},
                version=AGENT_VERSION,
                tags=[kind, model_name],
            ) as lf,
        ):
            out = await self._loop(
                kind, case_id, token, pre, model, model_name, prompt_version, question, history or [], attach
            )
            out.update(
                {
                    "model": model_name,
                    "agent_version": AGENT_VERSION,
                    "prompt_version": prompt_version,
                    "trace_id": format(span.get_span_context().trace_id, "032x"),
                    "case_number": caso.get("numero"),
                    "pii_removed": out.get("pii_removed", 0) + pii_in,
                }
            )
            out["langfuse_url"] = self.obs.trace_url(out["trace_id"])
            span.set_attribute("agent.status", out["status"])
            span.set_attribute("agent.citations_invalid", out["citations"]["invalid"])
            if lf is not None:
                lf.update(output={"status": out["status"], "conteudo": out["content"]})
        self.obs.flush()
        return out

    async def _loop(
        self,
        kind: str,
        case_id: str,
        token: str,
        pre: dict[str, Any],
        model: Any,
        model_name: str,
        prompt_version: str,
        question: str | None,
        history: list[Turn],
        attach: bool,
    ) -> dict[str, Any]:
        from langchain.agents import create_agent
        from langchain.agents.middleware import ModelCallLimitMiddleware, ToolCallLimitMiddleware
        from langchain.agents.structured_output import ToolStrategy

        schema = Dossie if kind == "dossier" else RespostaChat
        system = prompts.DOSSIE_SYSTEM if kind == "dossier" else prompts.CHAT_SYSTEM
        msgs: list[BaseMessage] = []
        for t in history[-4:]:
            msgs += [HumanMessage(pii.redact_text(t.pergunta)[0]), AIMessage(pii.redact_text(t.resposta)[0])]
        msgs.append(
            HumanMessage(prompts.dossie_user(pre) if kind == "dossier" else prompts.chat_user(pre, question or ""))
        )

        started = time.perf_counter()
        status, structured, err = "complete", None, None
        async with open_toolbox(case_id, token, self.s.mcp_urls, AGENT_VERSION, prompt_version, self.allow, pre) as box:
            agent = create_agent(
                model,
                box.tools,
                system_prompt=system,
                response_format=ToolStrategy(schema),
                middleware=[
                    ModelCallLimitMiddleware(run_limit=self.s.max_model_calls, exit_behavior="end"),
                    ToolCallLimitMiddleware(run_limit=self.s.max_tool_calls, exit_behavior="continue"),
                ],
                name=f"agente-{kind}",
            )
            try:
                result = await asyncio.wait_for(
                    agent.ainvoke(
                        {"messages": msgs},
                        config={
                            "callbacks": self.obs.callbacks(),
                            "run_name": f"agente.{kind}",
                            "recursion_limit": 4 * self.s.max_model_calls + 10,
                        },
                    ),
                    timeout=self.s.timeout_s,
                )
                structured = result.get("structured_response")
                if structured is None:
                    status, err = "incomplete", "orçamento de chamadas esgotado antes da resposta"
            except TimeoutError:
                status, err = "incomplete", f"tempo esgotado ({self.s.timeout_s:.0f} s)"
            except Exception as exc:  # erro do modelo ou do MCP: registra como incompleto
                log.exception("agente: execução falhou")
                status, err = "incomplete", f"falha na execução: {type(exc).__name__}"
            rec = box.recorder
            valid = rec.refs
            calls = [c.public() for c in rec.calls]
            pii_tools = sum(c.pii_removed for c in rec.calls)
            if kind == "dossier":
                d = structured if isinstance(structured, Dossie) else _dossie_incompleto(err)
                raw, n = pii.redact(d.model_dump())
                d = Dossie.model_validate(raw)
                d, report = citations.validate_dossie(d, valid)
                content = d.model_dump()
                summary = {"recommendation": d.recomendacao, "confidence": d.confianca}
            else:
                r = (
                    structured
                    if isinstance(structured, RespostaChat)
                    else RespostaChat(resposta=f"Não consegui concluir: {err}.", citacoes=[], recusou=False)
                )
                raw, n = pii.redact(r.model_dump())
                r = RespostaChat.model_validate(raw)
                r, report = citations.validate_chat(r, valid)
                content = r.model_dump()
                summary = {"recommendation": None, "confidence": None}
            if err:
                content["erro"] = err
            out = {
                "status": status,
                "content": content,
                "tool_calls": calls,
                **summary,
                "citations": {
                    "total": report.total,
                    "invalid": report.invalid,
                    "removed_findings": report.removed_findings,
                },
                "duration_ms": round((time.perf_counter() - started) * 1000),
                "pii_removed": n + pii_tools,
                "output": None,
            }
            if attach:
                # Pela mesma sessão de mcp-casos: o servidor carimba versão, client e analista do token.
                payload = {
                    "kind": kind,
                    "status": status,
                    "question": question,
                    "content": content,
                    "tool_calls": calls[:100],
                    "citations_total": report.total,
                    "citations_invalid": report.invalid,
                    "recommendation": summary["recommendation"],
                    "confidence": summary["confidence"],
                    "model": model_name,
                }
                try:
                    out["output"] = await box.attach(payload)
                except Exception as exc:
                    log.warning("agente: anexo ao caso falhou: %s", exc)
                    out["attach_error"] = str(exc)[:300]
            return out


def _dossie_incompleto(err: str | None) -> Dossie:
    return Dossie(
        resumo="O agente não concluiu o dossiê.",
        recomendacao="inconclusivo",
        confianca=0.0,
        tipologia_provavel="outra",
        achados=[],
        politicas=[],
        lacunas=[err or "sem resposta do modelo"],
        proximos_passos=["investigar manualmente"],
    )
