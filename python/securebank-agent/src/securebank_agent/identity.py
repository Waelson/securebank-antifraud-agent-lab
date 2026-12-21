"""Identidades do agente.

* Analista -> API do agente: token do analista (aud ``api-agente``) emitido para a UI de
  análise (azp ``bff-analise``) ou para o client de laboratório do smoke.
* Agente assistente -> MCP: *token exchange* padrão do Keycloak (V2, RFC 8693). O token do
  analista vira um token do client ``agente-assistente`` com as audiências dos servidores MCP:
  o sujeito continua sendo o analista (papéis e segmentos dele) e o ``azp`` passa a ser o
  agente. A política ``mcp.ferramentas`` cruza os dois: ferramenta liberada para o agente E
  caso dentro do segmento do analista. O claim ``act`` da delegação ainda é preview no
  Keycloak; por isso a interseção é feita na política, não no token.
* Agente investigador (avaliação): client credentials do client ``agente-investigador``.
* Worker autônomo (fase 6): client credentials do client ``agente-autonomo``, sem humano.
  Client separado para o kill switch do worker (mcp.ferramentas) não derrubar a avaliação, e
  para só ele alcançar o mcp-med.

Os segredos dos clients ficam no Vault (secret/agent-worker/keycloak-*), lidos pelo AppRole.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

import httpx
from fastapi import HTTPException, Request

TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"  # noqa: S105 - nome do grant
ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"  # noqa: S105 - tipo do token
MCP_AUDIENCES = ("mcp-casos", "mcp-clientes", "mcp-conhecimento")


@dataclass(frozen=True)
class Analyst:
    """Quem pediu: o analista da sessão da UI."""

    username: str
    subject: str
    roles: list[str]
    token: str
    azp: str


def make_verifier(
    issuer: str, audience: str, allowed: list[str], analyst_roles: list[str], jwks_url: str | None = None
):
    """Dependência do FastAPI: valida o token do analista e devolve o ``Analyst``."""
    import jwt

    jwks = jwt.PyJWKClient(jwks_url or issuer.rstrip("/") + "/protocol/openid-connect/certs", cache_keys=True)

    def verify(request: Request) -> Analyst:
        auth = request.headers.get("authorization", "")
        if not auth.lower().startswith("bearer "):
            raise HTTPException(401, "token ausente")
        token = auth[7:]
        try:
            key = jwks.get_signing_key_from_jwt(token)
            claims = jwt.decode(
                token,
                key.key,
                algorithms=["RS256"],
                audience=audience,
                issuer=issuer,
                options={"require": ["exp", "iss", "aud", "sub"]},
            )
        except Exception as exc:
            raise HTTPException(401, f"token inválido: {exc}") from exc
        return analyst_from_claims(claims, token, allowed, analyst_roles)

    return verify


def analyst_from_claims(claims: dict[str, Any], token: str, allowed: list[str], analyst_roles: list[str]) -> Analyst:
    if claims.get("azp") not in allowed:
        raise HTTPException(403, "client não autorizado a chamar o agente")
    username = claims.get("preferred_username") or ""
    if not username or username.startswith("service-account-"):
        raise HTTPException(403, "o agente assistente só atende um analista humano")
    roles = list((claims.get("realm_access") or {}).get("roles") or [])
    if not set(roles) & set(analyst_roles):
        raise HTTPException(403, "papel de analista ausente")
    return Analyst(username=username, subject=claims["sub"], roles=roles, token=token, azp=claims["azp"])


@dataclass
class ClientCreds:
    client_id: str
    client_secret: str


@dataclass
class Keycloak:
    """Emite os tokens do agente no endpoint de token do realm."""

    token_url: str
    assistente: ClientCreds | None
    investigador: ClientCreds | None
    http: httpx.AsyncClient = field(default_factory=lambda: httpx.AsyncClient(timeout=10))
    _cache: tuple[str, float] | None = None

    async def _post(self, data: dict[str, Any]) -> dict[str, Any]:
        r = await self.http.post(self.token_url, data=data)
        if r.status_code != 200:
            try:
                err = r.json()
                msg = f"{err.get('error')}: {err.get('error_description', '')}"
            except Exception:
                msg = r.text[:200]
            raise PermissionError(f"Keycloak recusou o token do agente ({r.status_code}): {msg}")
        return r.json()

    async def exchange(self, subject_token: str) -> str:
        """Token do agente assistente em nome do analista (token exchange V2)."""
        if self.assistente is None:
            raise PermissionError("client agente-assistente sem segredo no Vault")
        body = await self._post(
            {
                "grant_type": TOKEN_EXCHANGE,
                "client_id": self.assistente.client_id,
                "client_secret": self.assistente.client_secret,
                "subject_token": subject_token,
                "subject_token_type": ACCESS_TOKEN_TYPE,
                "requested_token_type": ACCESS_TOKEN_TYPE,
                "audience": list(MCP_AUDIENCES),
            }
        )
        return body["access_token"]

    async def service_token(self) -> str:
        """Token do agente investigador (client credentials), com cache até perto de expirar."""
        if self.investigador is None:
            raise PermissionError("client agente-investigador sem segredo no Vault")
        now = time.time()
        if self._cache and self._cache[1] - 30 > now:
            return self._cache[0]
        body = await self._post(
            {
                "grant_type": "client_credentials",
                "client_id": self.investigador.client_id,
                "client_secret": self.investigador.client_secret,
            }
        )
        self._cache = (body["access_token"], now + float(body.get("expires_in", 300)))
        return body["access_token"]


def creds_from_vault(vault: Any, path: str) -> ClientCreds | None:
    try:
        d = vault.kv(path)
        return ClientCreds(d["client_id"], d["client_secret"])
    except Exception:
        return None
