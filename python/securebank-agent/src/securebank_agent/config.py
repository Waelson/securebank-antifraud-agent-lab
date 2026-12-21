"""Configuração por variável de ambiente (nenhum segredo: os segredos vêm do Vault)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field


def _list(name: str, default: str) -> list[str]:
    return [x.strip() for x in os.environ.get(name, default).split(",") if x.strip()]


@dataclass(frozen=True)
class Settings:
    issuer: str = field(
        default_factory=lambda: os.environ.get("OIDC_ISSUER", "http://keycloak.localhost:8080/realms/securebank")
    )
    audience: str = field(default_factory=lambda: os.environ.get("OIDC_AUDIENCE", "api-agente"))
    # Clients que podem chamar a API do agente com o token do analista.
    allowed_clients: list[str] = field(default_factory=lambda: _list("ALLOWED_CLIENTS", "bff-analise,lab-analista"))
    analyst_roles: list[str] = field(
        default_factory=lambda: _list("ANALYST_ROLES", "analista_n1,analista_n2,supervisor")
    )
    mcp_urls: dict[str, str] = field(
        default_factory=lambda: {
            "mcp-casos": os.environ.get("MCP_CASOS_URL", "http://mcp-casos:8080"),
            "mcp-clientes": os.environ.get("MCP_CLIENTES_URL", "http://mcp-clientes:8080"),
            "mcp-conhecimento": os.environ.get("MCP_CONHECIMENTO_URL", "http://mcp-conhecimento:8080"),
        }
    )
    # auto: OpenAI se a chave estiver no Vault, senão o modelo roteirizado local.
    llm_provider: str = field(default_factory=lambda: os.environ.get("AGENT_LLM_PROVIDER", "auto"))
    model: str = field(default_factory=lambda: os.environ.get("AGENT_MODEL", "gpt-5.4-mini"))
    max_model_calls: int = field(default_factory=lambda: int(os.environ.get("AGENT_MAX_MODEL_CALLS", "12")))
    max_tool_calls: int = field(default_factory=lambda: int(os.environ.get("AGENT_MAX_TOOL_CALLS", "25")))
    timeout_s: float = field(default_factory=lambda: float(os.environ.get("AGENT_TIMEOUT_S", "120")))
    langfuse_url: str = field(default_factory=lambda: os.environ.get("LANGFUSE_URL", ""))
    vault_prefix: str = field(default_factory=lambda: os.environ.get("VAULT_PREFIX", "agent-worker"))
