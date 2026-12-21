"""rag-processador: FastAPI chamado só pela rag-api (token do client rag-ingestao).

POST /extract?file_type=pdf   corpo = bytes do arquivo (tipo real já validado)
POST /chunk                   {"text": "..."} (texto já mascarado pela rag-api)
POST /embed                   {"texts": [...], "classification": "...", "model": ""}
GET  /models                  modelo padrão e se há chave da OpenAI

A chave da OpenAI fica no Vault (secret/rag-processador/openai) e é relida a cada minuto:
``make vault-openai`` passa a valer sem reiniciar.
"""

from __future__ import annotations

import logging
import os
import threading
import time
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from opentelemetry import trace
from pydantic import BaseModel, Field

from .chunk import chunk_text
from .embed import Embedders, LocalEmbedder, OpenAIEmbedder
from .extract import extract

log = logging.getLogger("securebank_rag")
tracer = trace.get_tracer("rag-processador")
MAX_BYTES = 5 << 20


class ChunkReq(BaseModel):
    text: str = Field(max_length=2_000_000)
    size: int = Field(default=900, ge=200, le=4000)
    overlap: int = Field(default=150, ge=0, le=1000)


class EmbedReq(BaseModel):
    texts: list[str] = Field(min_length=1, max_length=128)
    classification: str = ""
    model: str = ""


def make_verifier(issuer: str, audience: str, allowed: list[str], jwks_url: str | None = None):
    import jwt

    jwks = jwt.PyJWKClient(jwks_url or issuer.rstrip("/") + "/protocol/openid-connect/certs", cache_keys=True)

    def verify(request: Request) -> dict[str, Any]:
        auth = request.headers.get("authorization", "")
        if not auth.lower().startswith("bearer "):
            raise HTTPException(401, "token ausente")
        token = auth[7:]
        try:
            key = jwks.get_signing_key_from_jwt(token)
            claims = jwt.decode(
                token, key.key, algorithms=["RS256"], audience=audience, issuer=issuer,
                options={"require": ["exp", "iss", "aud"]},
            )
        except Exception as exc:
            raise HTTPException(401, f"token inválido: {exc}") from exc
        if claims.get("azp") not in allowed:
            raise HTTPException(403, "client não autorizado")
        return claims

    return verify


def create_app(embedders: Embedders, verify: Any | None = None) -> FastAPI:
    app = FastAPI(title="Processador do RAG", version="0.4.0", docs_url=None, redoc_url=None)
    auth = verify or (lambda: None)

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz")
    def readyz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/models", dependencies=[Depends(auth)])
    def models() -> dict[str, Any]:
        return embedders.info()

    @app.post("/extract", dependencies=[Depends(auth)])
    async def do_extract(request: Request, file_type: str = Query(pattern="^(pdf|docx|txt|md)$")) -> dict[str, Any]:
        data = await request.body()
        if not data or len(data) > MAX_BYTES:
            raise HTTPException(413, "arquivo vazio ou acima de 5 MB")
        with tracer.start_as_current_span("rag.extract") as span:
            span.set_attribute("rag.file_type", file_type)
            try:
                ex = extract(file_type, data)
            except Exception as exc:
                raise HTTPException(422, f"falha na extração: {exc}") from exc
            span.set_attribute("rag.chars", len(ex.text))
        return {"text": ex.text, "pages": ex.pages, "warnings": [w.__dict__ for w in ex.warnings]}

    @app.post("/chunk", dependencies=[Depends(auth)])
    def do_chunk(req: ChunkReq) -> dict[str, Any]:
        chunks = chunk_text(req.text, req.size, req.overlap)
        return {"chunks": [{"ord": c.ord, "text": c.text} for c in chunks]}

    @app.post("/embed", dependencies=[Depends(auth)])
    def do_embed(req: EmbedReq) -> dict[str, Any]:
        try:
            emb = embedders.by_name(req.model) if req.model else embedders.default_for(req.classification)
        except KeyError as exc:
            raise HTTPException(400, f"modelo desconhecido: {req.model}") from exc
        if req.classification == "restrito" and emb is not embedders.local:
            raise HTTPException(400, "documento restrito não sai para a OpenAI")
        with tracer.start_as_current_span("rag.embed") as span:
            span.set_attribute("rag.model", emb.name)
            span.set_attribute("rag.texts", len(req.texts))
            try:
                vectors = emb.embed(req.texts)
            except Exception as exc:
                raise HTTPException(502, str(exc)) from exc
        return {"model": emb.name, "dims": len(vectors[0]) if vectors else 0, "vectors": vectors}

    return app


class VaultKey:
    """Lê a chave da OpenAI do Vault e a renova a cada ``interval`` segundos."""

    def __init__(self, path: str, interval: float = 60.0):
        self.path, self.interval = path, interval
        self.key = ""
        self.vault = None
        self.lock = threading.Lock()

    def refresh(self) -> None:
        try:
            if self.vault is None:
                from securebank_common.vault import VaultClient

                self.vault = VaultClient().login()
            key = self.vault.kv(self.path).get("api_key", "")
        except Exception as exc:  # sem a chave: segue com o modelo local
            log.info("chave da OpenAI indisponível: %s", exc)
            self.vault = None if "permission" in str(exc).lower() else self.vault
            key = ""
        with self.lock:
            self.key = key

    def __call__(self) -> str:
        with self.lock:
            return self.key

    def watch(self) -> None:
        def loop() -> None:
            while True:
                time.sleep(self.interval)
                self.refresh()

        threading.Thread(target=loop, daemon=True, name="vault-openai").start()


def main() -> None:  # pragma: no cover - entrypoint do container
    import sys

    import uvicorn
    from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
    from securebank_common.otel import setup

    if len(sys.argv) > 1 and sys.argv[1] == "healthcheck":
        import urllib.request

        urllib.request.urlopen("http://127.0.0.1:8080/readyz", timeout=2)  # noqa: S310
        return
    logging.basicConfig(level=logging.INFO)
    setup("rag-processador", "0.4.0")
    key = VaultKey(os.environ.get("VAULT_OPENAI_SECRET", "rag-processador/openai"))
    key.refresh()
    key.watch()
    embedders = Embedders(os.environ.get("EMBEDDING_PROVIDER", "auto"), LocalEmbedder(), OpenAIEmbedder(key))
    log.info("embeddings: %s", embedders.info())
    verify = make_verifier(
        issuer=os.environ["OIDC_ISSUER"],
        audience=os.environ.get("OIDC_AUDIENCE", "api-rag-processador"),
        allowed=[c.strip() for c in os.environ.get("ALLOWED_CLIENTS", "rag-ingestao").split(",") if c.strip()],
        jwks_url=os.environ.get("OIDC_JWKS_URL") or None,
    )
    app = create_app(embedders, verify)
    FastAPIInstrumentor.instrument_app(app, excluded_urls="healthz,readyz", exclude_spans=["receive", "send"])
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", "8080")),  # noqa: S104
                log_level="warning", access_log=False)
