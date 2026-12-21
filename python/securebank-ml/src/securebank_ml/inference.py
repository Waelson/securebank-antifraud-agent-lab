"""Inferência do modelo antifraude (FastAPI), chamada só pelo gateway Go (antifraude).

POST /score recebe o corpo do /fraud/evaluate e o estado das features lido do Redis pelo
gateway, calcula as features com ``features.compute`` (o mesmo código do treino), aplica o
champion e, se existir, o challenger em shadow. O score do challenger volta como
``shadow`` e nunca decide nada.

O modelo fica em memória; uma thread confere os aliases no MLflow a cada
``MODEL_RELOAD_S`` segundos e troca o modelo sem reiniciar (promoção = mudar o alias).
"""

from __future__ import annotations

import logging
import os
import threading
import time
from collections import deque
from typing import Any

import numpy as np
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from opentelemetry import metrics, trace
from pydantic import BaseModel, Field

from . import features
from .metrics import psi
from .model import Bundle

log = logging.getLogger("securebank_ml.inference")
logging.getLogger("httpx").setLevel(logging.WARNING)  # sem uma linha por consulta ao MLflow
tracer = trace.get_tracer("ml-inferencia")


class ScoreRequest(BaseModel):
    request: dict[str, Any]
    state: dict[str, Any] = Field(default_factory=dict)
    # O TreeSHAP custa ~10 ms por transação (contra 0,3 ms do score): os motivos só são
    # calculados quando o score passa deste valor. O gateway manda o corte "flag" do
    # segmento, então toda transação que sai do APPROVED vem com motivos.
    explain_min_score: float = 0.0


class Models:
    """Champion e challenger carregados, trocados de forma atômica."""

    def __init__(self, registry: Any | None, psi_window: int = 5000) -> None:
        self.registry = registry
        self.lock = threading.Lock()
        self.champion: Bundle | None = None
        self.challenger: Bundle | None = None
        self.versions: dict[str, str | None] = {"champion": None, "challenger": None}
        self.recent: deque[float] = deque(maxlen=psi_window)
        self.last_error: str | None = None

    def refresh(self) -> None:
        if self.registry is None:
            return
        for alias in ("champion", "challenger"):
            try:
                res = self.registry.resolve(alias)
                version = res.version if res else None
                if version == self.versions[alias]:
                    continue
                bundle = self.registry.load(alias)[0] if res else None
                with self.lock:
                    setattr(self, alias, bundle)
                    self.versions[alias] = version
                    if alias == "champion":
                        self.recent.clear()
                log.info("modelo carregado", extra={"alias": alias, "version": version})
                self.last_error = None
            except Exception as exc:  # MLflow fora do ar: fica com o que já tem
                self.last_error = f"{alias}: {exc}"
                log.warning("falha ao atualizar o modelo", extra={"alias": alias, "erro": str(exc)})

    def watch(self, interval: float) -> None:
        def loop() -> None:
            while True:
                time.sleep(interval)
                self.refresh()

        threading.Thread(target=loop, daemon=True, name="model-reload").start()

    def psi(self) -> float | None:
        with self.lock:
            champ, recent = self.champion, list(self.recent)
        if champ is None or len(recent) < 200 or "psi_reference" not in champ.meta:
            return None
        ref = champ.meta["psi_reference"]
        edges = np.asarray(ref["edges"])
        counts = np.bincount(np.searchsorted(edges, np.asarray(recent), side="right"), minlength=len(edges) + 1)
        return psi(np.asarray(ref["expected"]), counts)


def make_verifier(issuer: str, audience: str, allowed: list[str], jwks_url: str | None = None):
    import jwt

    jwks = jwt.PyJWKClient(
        jwks_url or issuer.rstrip("/") + "/protocol/openid-connect/certs", cache_keys=True, lifespan=300
    )

    def verify(request: Request) -> dict[str, Any]:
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
                options={"require": ["exp", "iss", "aud"]},
            )
        except Exception as exc:
            raise HTTPException(401, f"token inválido: {exc}") from exc
        if claims.get("azp") not in allowed:
            raise HTTPException(403, "client não autorizado")
        return claims

    return verify


def create_app(models: Models, verify: Any | None = None) -> FastAPI:
    app = FastAPI(title="Inferência do modelo antifraude", version="0.2.0", docs_url=None, redoc_url=None)
    meter = metrics.get_meter("ml-inferencia")
    latency = meter.create_histogram(
        "ml.inference.latency",
        unit="ms",
        description="Tempo do /score (features + modelo)",
        explicit_bucket_boundaries_advisory=[1, 2, 5, 10, 20, 50, 100, 250, 500],
    )
    scores = meter.create_histogram(
        "ml.score",
        description="Score calibrado por modelo",
        explicit_bucket_boundaries_advisory=[0.005, 0.01, 0.02, 0.05, 0.1, 0.2, 0.3, 0.5, 0.7, 0.9, 0.95, 0.99],
    )
    errors = meter.create_counter("ml.inference.errors", description="Erros do /score")

    def _psi_cb(_options: Any) -> list[metrics.Observation]:
        v = models.psi()
        if v is None:
            return []
        return [metrics.Observation(v, {"model_version": models.champion.version if models.champion else "-"})]

    meter.create_observable_gauge(
        "ml.score.psi", callbacks=[_psi_cb], description="PSI do score do champion contra a referência do treino"
    )
    auth = verify or (lambda: None)

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz")
    def readyz() -> JSONResponse:
        ok = models.champion is not None
        body = {
            "status": "ok" if ok else "sem modelo champion",
            "versions": models.versions,
            "last_error": models.last_error,
        }
        return JSONResponse(body, status_code=200 if ok else 503)

    @app.get("/model", dependencies=[Depends(auth)])
    def model_info() -> dict[str, Any]:
        out: dict[str, Any] = {"psi": models.psi()}
        for alias in ("champion", "challenger"):
            b: Bundle | None = getattr(models, alias)
            out[alias] = (
                None
                if b is None
                else {
                    "model_version": b.version,
                    "trained_at": b.meta.get("trained_at"),
                    "run_id": b.meta.get("run_id"),
                }
            )
        return out

    @app.post("/score", dependencies=[Depends(auth)])
    async def score(body: ScoreRequest) -> dict[str, Any]:
        start = time.perf_counter()
        with models.lock:
            champ, chall = models.champion, models.challenger
        if champ is None:
            errors.add(1, {"reason": "no_model"})
            raise HTTPException(503, "sem modelo champion carregado")
        req = body.request
        try:
            with tracer.start_as_current_span("ml.features"):
                feats = features.compute(req, body.state.get("customer"), body.state.get("payee"))
                x = np.asarray([features.vector(feats)], dtype=np.float32)
        except (KeyError, TypeError, ValueError) as exc:
            errors.add(1, {"reason": "bad_request"})
            raise HTTPException(400, f"requisição inválida: {exc}") from exc
        with tracer.start_as_current_span("ml.predict") as span:
            raw = float(champ.raw(x)[0])
            s = float(np.clip(champ.calibrator(raw), 0.0, 1.0))
            reasons = champ.explain(x[0], feats) if s >= body.explain_min_score else []
            span.set_attribute("model_version", champ.version)
            span.set_attribute("score", round(s, 4))
        shadow = None
        if chall is not None:
            with tracer.start_as_current_span("ml.predict_shadow"):
                shadow = {"score": round(float(chall.score(x)[0]), 6), "model_version": chall.version}
        models.recent.append(s)
        ms = (time.perf_counter() - start) * 1000
        latency.record(ms, {"model_version": champ.version})
        scores.record(s, {"model_version": champ.version, "role": "champion"})
        if shadow:
            scores.record(shadow["score"], {"model_version": shadow["model_version"], "role": "challenger"})
        return {
            "score": round(s, 6),
            "raw_score": round(raw, 6),
            "reasons": reasons,
            "model_version": champ.version,
            "shadow": shadow,
            "latency_ms": round(ms, 3),
        }

    return app


def build() -> FastAPI:  # pragma: no cover - montagem do app no container (um por worker)
    from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
    from securebank_common.otel import setup

    from .registry import Registry

    setup("ml-inferencia", "0.2.0")
    models = Models(Registry(os.environ.get("MLFLOW_TRACKING_URI", "http://mlflow:5000")))
    models.refresh()
    models.watch(float(os.environ.get("MODEL_RELOAD_S", "30")))
    verify = make_verifier(
        issuer=os.environ["OIDC_ISSUER"],
        audience=os.environ.get("OIDC_AUDIENCE", "api-ml-inferencia"),
        allowed=[c.strip() for c in os.environ.get("ALLOWED_CLIENTS", "antifraude").split(",") if c.strip()],
        jwks_url=os.environ.get("OIDC_JWKS_URL") or None,
    )
    app = create_app(models, verify)
    # Sem os spans internos de receive/send do ASGI: são 2 por requisição e só pesam no
    # coletor (a 120 TPS ele chegou a recusar dados por memória).
    FastAPIInstrumentor.instrument_app(app, excluded_urls="healthz,readyz", exclude_spans=["receive", "send"])
    return app


def main() -> None:  # pragma: no cover - entrypoint do container
    import uvicorn

    # O /score é CPU puro em Python: um processo só atende ~100 req/s e, com a CPU
    # disputada (CI, notebook), fila e estoura o timeout de 100 ms do antifraude a 120 TPS.
    # INFERENCE_WORKERS processos (cada um com o modelo carregado, ~100 MB) dividem a carga.
    workers = int(os.environ.get("INFERENCE_WORKERS", "1"))
    opts: dict[str, Any] = {
        "host": "0.0.0.0",  # noqa: S104 (dentro do container; a porta não é publicada no host)
        "port": int(os.environ.get("PORT", "8080")),
        "log_level": "warning",
        "access_log": False,
    }
    if workers > 1:
        uvicorn.run("securebank_ml.inference:build", factory=True, workers=workers, **opts)
    else:
        uvicorn.run(build(), **opts)
