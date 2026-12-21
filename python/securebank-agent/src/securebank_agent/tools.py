"""Ferramentas MCP do agente: allowlist com hash, sessões presas ao caso e gravação das chamadas.

Cada servidor MCP é aberto em ``<url>/mcp/cases/<case_id>``: o caso é fixado pelo código do
agente, não pelo LLM (nenhuma ferramenta recebe case_id). Antes de entregar as ferramentas
ao modelo, o agente compara nome, descrição, schema e anotações de cada uma com o hash
registrado em ``allowlist.yaml``. Uma ferramenta nova ou alterada no servidor não chega ao
LLM até alguém revisar e atualizar a allowlist (``services/mcp/testdata/tools.json`` é o
snapshot do lado Go; o teste dos dois lados falha se divergirem).

O interceptor grava cada chamada (servidor, ferramenta, hash dos argumentos, latência,
negação da política, refs devolvidas) e passa a guarda de dados pessoais no resultado.
"""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import AsyncIterator
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import asdict, dataclass, field
from importlib import resources
from typing import Any

import yaml
from langchain_core.tools import BaseTool
from mcp import ClientSession
from mcp.types import CallToolResult, TextContent, Tool
from opentelemetry.propagate import inject

from . import pii

# Chamadas pelo código depois das validações; o LLM nunca recebe estas ferramentas
# (espelho de CodeOnlyTools em services/mcp/tools.go).
ATTACH_TOOL = "attach_agent_output"
CLAIM_TOOL = "claim_investigation"
PROPOSE_TOOL = "propose_med"
CODE_ONLY = frozenset({ATTACH_TOOL, CLAIM_TOOL, PROPOSE_TOOL})
DENIED_PREFIX = "negado pela política"


def canonical(tool: dict[str, Any]) -> str:
    """JSON canônico do que define uma ferramenta (o que o LLM lê e o que o servidor aceita)."""
    keep = {
        "name": tool["name"],
        "description": tool.get("description") or "",
        "inputSchema": tool.get("inputSchema") or {},
        "annotations": tool.get("annotations") or {},
    }
    return json.dumps(keep, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def tool_hash(tool: dict[str, Any]) -> str:
    return hashlib.sha256(canonical(tool).encode()).hexdigest()


def tool_dict(t: Tool) -> dict[str, Any]:
    ann = t.annotations.model_dump(exclude_none=True, by_alias=True) if t.annotations else {}
    return {"name": t.name, "description": t.description, "inputSchema": t.inputSchema, "annotations": ann}


def load_allowlist(path: str | None = None) -> dict[str, dict[str, str]]:
    """servidor -> {ferramenta: sha256}."""
    if path:
        with open(path, encoding="utf-8") as f:
            raw = yaml.safe_load(f)
    else:
        raw = yaml.safe_load(resources.files(__package__).joinpath("allowlist.yaml").read_text(encoding="utf-8"))
    return {srv: dict(tools or {}) for srv, tools in (raw.get("servidores") or {}).items()}


class AllowlistError(RuntimeError):
    """Ferramenta do servidor diverge da allowlist revisada."""


def check_tools(server: str, tools: list[Tool], allow: dict[str, dict[str, str]]) -> list[str]:
    """Nomes das ferramentas liberadas. Hash divergente derruba a sessão inteira."""
    expected = allow.get(server)
    if expected is None:
        raise AllowlistError(f"servidor {server} fora da allowlist")
    ok = []
    for t in tools:
        want = expected.get(t.name)
        if want is None:
            continue  # ferramenta nova: ignorada até ser revisada
        got = tool_hash(tool_dict(t))
        if got != want:
            raise AllowlistError(f"{server}/{t.name}: hash {got[:12]} difere do revisado {want[:12]}")
        ok.append(t.name)
    missing = set(expected) - set(ok)
    if missing:
        raise AllowlistError(f"{server}: ferramentas revisadas ausentes no servidor: {sorted(missing)}")
    return ok


def collect_refs(value: Any) -> list[str]:
    """Todas as refs (chave ``ref``) de um resultado, em ordem e sem repetição."""
    out: list[str] = []

    def walk(v: Any) -> None:
        if isinstance(v, dict):
            r = v.get("ref")
            if isinstance(r, str) and r not in out:
                out.append(r)
            for x in v.values():
                walk(x)
        elif isinstance(v, list):
            for x in v:
                walk(x)

    walk(value)
    return out


@dataclass
class ToolCall:
    server: str
    tool: str
    arguments_sha256: str
    latency_ms: float
    ok: bool
    denied: bool
    refs: list[str]
    result_bytes: int
    truncated: bool = False
    pii_removed: int = 0
    error: str | None = None

    def public(self) -> dict[str, Any]:
        d = asdict(self)
        d.pop("pii_removed")
        return d


@dataclass
class Recorder:
    """Interceptor das chamadas MCP feitas pelo LLM."""

    calls: list[ToolCall] = field(default_factory=list)
    results: dict[str, Any] = field(default_factory=dict)  # "servidor/ferramenta#n" -> dados

    @property
    def refs(self) -> set[str]:
        return {r for c in self.calls for r in c.refs}

    async def __call__(self, request: Any, handler: Any) -> Any:
        start = time.perf_counter()
        args_hash = hashlib.sha256(json.dumps(request.args, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
        result = await handler(request)
        latency = round((time.perf_counter() - start) * 1000, 1)
        if not isinstance(result, CallToolResult):
            return result
        text = "".join(c.text for c in result.content if isinstance(c, TextContent))
        text, removed = pii.redact_text(text)
        call = ToolCall(
            server=request.server_name,
            tool=request.name,
            arguments_sha256=args_hash,
            latency_ms=latency,
            ok=not result.isError,
            denied=bool(result.isError and DENIED_PREFIX in text),
            refs=[],
            result_bytes=len(text.encode()),
            pii_removed=removed,
        )
        if result.isError:
            call.error = text[:300]
        else:
            try:
                env = json.loads(text)
                call.truncated = bool(env.get("truncado"))
                call.refs = collect_refs(env.get("dados"))
                self.results[f"{request.server_name}/{request.name}#{len(self.calls)}"] = env.get("dados")
            except (ValueError, AttributeError):
                pass
        self.calls.append(call)
        return CallToolResult(content=[TextContent(type="text", text=text)], isError=result.isError)


@dataclass
class ToolBox:
    """Ferramentas de um caso: as entregues ao LLM e a sessão usada para anexar a saída."""

    tools: list[BaseTool]
    recorder: Recorder
    casos: ClientSession
    preflight: dict[str, Any]

    async def attach(self, payload: dict[str, Any]) -> dict[str, Any]:
        res = await self.casos.call_tool(ATTACH_TOOL, payload)
        text = _text(res)
        if res.isError:
            raise RuntimeError(f"attach_agent_output recusado: {text[:300]}")
        return json.loads(text).get("dados") or {}


def _headers(token: str, agent_version: str, prompt_version: str) -> dict[str, str]:
    h = {"Authorization": f"Bearer {token}", "X-Agent-Version": agent_version, "X-Prompt-Version": prompt_version}
    inject(h)  # traceparent do span atual (o do agente, no trace da transação)
    return h


def _client(case_id: str, urls: dict[str, str], headers: dict[str, str]) -> Any:
    from langchain_mcp_adapters.client import MultiServerMCPClient

    return MultiServerMCPClient(
        {
            name: {
                "transport": "streamable_http",
                "url": f"{url.rstrip('/')}/mcp/cases/{case_id}",
                "headers": dict(headers),
            }
            for name, url in urls.items()
        }
    )


def _text(res: CallToolResult) -> str:
    return "".join(c.text for c in res.content if isinstance(c, TextContent))


async def preflight(
    case_id: str, token: str, urls: dict[str, str], agent_version: str, prompt_version: str
) -> dict[str, Any]:
    """``get_case_summary`` chamado pelo código antes do LLM.

    Traz o trace_id da transação (o agente roda dentro desse trace) e o contexto inicial do
    prompt. Também prova cedo que o token alcança o caso: negado aqui, nada mais roda.
    """
    client = _client(case_id, {"mcp-casos": urls["mcp-casos"]}, _headers(token, agent_version, prompt_version))
    async with client.session("mcp-casos") as sess:
        res = await sess.call_tool("get_case_summary", {})
    text, _ = pii.redact_text(_text(res))
    if res.isError:
        raise PermissionError(text[:300])
    return json.loads(text).get("dados") or {}


@asynccontextmanager
async def open_toolbox(
    case_id: str,
    token: str,
    urls: dict[str, str],
    agent_version: str,
    prompt_version: str,
    allow: dict[str, dict[str, str]],
    pre: dict[str, Any],
) -> AsyncIterator[ToolBox]:
    """Abre os três servidores MCP presos ao caso e confere a allowlist."""
    from langchain_mcp_adapters.tools import load_mcp_tools

    client = _client(case_id, urls, _headers(token, agent_version, prompt_version))
    recorder = Recorder()
    # As refs do preflight também valem como citação.
    recorder.calls.append(
        ToolCall(
            server="mcp-casos",
            tool="get_case_summary",
            arguments_sha256=hashlib.sha256(b"{}").hexdigest(),
            latency_ms=0,
            ok=True,
            denied=False,
            refs=collect_refs(pre),
            result_bytes=len(json.dumps(pre, ensure_ascii=False).encode()),
        )
    )
    async with AsyncExitStack() as stack:
        sessions = {name: await stack.enter_async_context(client.session(name)) for name in urls}
        tools: list[BaseTool] = []
        for name, sess in sessions.items():
            listed = (await sess.list_tools()).tools
            allowed = set(check_tools(name, listed, allow)) - CODE_ONLY
            for t in await load_mcp_tools(sess, server_name=name, tool_interceptors=[recorder]):
                if t.name in allowed:
                    tools.append(t)
        yield ToolBox(tools=tools, recorder=recorder, casos=sessions["mcp-casos"], preflight=pre)


class CodeToolError(RuntimeError):
    """Ferramenta de código recusada (pela política ou pelo serviço por trás)."""

    def __init__(self, message: str, denied: bool):
        super().__init__(message)
        self.denied = denied


async def call_code_tool(
    server: str,
    url: str,
    case_id: str,
    token: str,
    tool: str,
    args: dict[str, Any],
    allow: dict[str, dict[str, str]],
    agent_version: str,
    prompt_version: str,
) -> dict[str, Any]:
    """Chama uma ferramenta de código (claim_investigation, propose_med) numa sessão presa ao caso.

    A definição passa pela mesma allowlist com hash das ferramentas do LLM: uma propose_med
    alterada no servidor não é chamada.
    """
    if tool not in CODE_ONLY:
        raise ValueError(f"{tool} não é ferramenta de código")
    client = _client(case_id, {server: url}, _headers(token, agent_version, prompt_version))
    async with client.session(server) as sess:
        listed = (await sess.list_tools()).tools
        if tool not in check_tools(server, listed, allow):
            raise AllowlistError(f"{server}/{tool} fora da allowlist")
        res = await sess.call_tool(tool, args)
    text = _text(res)
    if res.isError:
        raise CodeToolError(f"{tool}: {text[:300]}", denied=DENIED_PREFIX in text)
    return json.loads(text).get("dados") or {}
