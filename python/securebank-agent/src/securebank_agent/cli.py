"""securebank-agent serve | eval | healthcheck | netcheck

serve sobe a API do agente assistido e, com AGENT_WORKER=1, o worker autônomo (fase 6) numa
thread do mesmo processo (um container a menos no Mac), com identidade própria: o client
agente-autonomo, segredo em secret/agent-worker/keycloak-autonomo.
"""

from __future__ import annotations

import argparse
import logging
import os
import sys


def _runtime() -> tuple[object, object, object, object, object]:
    """Vault, Keycloak, chave da OpenAI e Langfuse: tudo pelo AppRole do agent-worker."""
    from securebank_common.otel import setup
    from securebank_common.vault import VaultClient

    from . import AGENT_VERSION
    from .config import Settings
    from .identity import Keycloak, creds_from_vault
    from .keys import VaultKey
    from .observability import Observability

    s = Settings()
    tp = setup(os.environ.get("OTEL_SERVICE_NAME", "agente"), AGENT_VERSION)
    vault = VaultClient().login()
    prefix = s.vault_prefix
    kc = Keycloak(
        token_url=s.issuer.rstrip("/") + "/protocol/openid-connect/token",
        assistente=creds_from_vault(vault, f"{prefix}/keycloak-assistente"),
        investigador=creds_from_vault(vault, f"{prefix}/keycloak-investigador"),
    )
    key = VaultKey(vault, f"{prefix}/openai")
    key.refresh()
    key.watch()
    obs = Observability.setup(vault, s.langfuse_url, tp)
    return s, kc, key, obs, vault


def main() -> None:  # pragma: no cover - entrypoint do container
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    p = argparse.ArgumentParser(prog="securebank-agent")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("serve")
    sub.add_parser("healthcheck")
    sub.add_parser("netcheck", help="confere o isolamento de rede do container (make check-fase6)")
    ev = sub.add_parser("eval", help="avaliação do agente com casos reais do laboratório e red team")
    ev.add_argument("--dataset", default=None, help="YAML do dataset (padrão: o embutido)")
    ev.add_argument("--max-cases", type=int, default=40)
    ev.add_argument("--out", default="/tmp/agent-eval.json")  # noqa: S108 - relatório descartável do job
    ev.add_argument("--simulation-run-id", default=None)
    args = p.parse_args()

    if args.cmd == "healthcheck":
        import urllib.request

        urllib.request.urlopen(f"http://127.0.0.1:{os.environ.get('PORT', '8080')}/readyz", timeout=2)  # noqa: S310
        return
    if args.cmd == "netcheck":
        from .netcheck import main as netcheck

        sys.exit(netcheck())

    from .agent import Investigador
    from .tools import load_allowlist

    s, kc, key, obs, vault = _runtime()
    agent = Investigador(s, kc, key, load_allowlist(), obs)  # type: ignore[arg-type]

    if args.cmd == "eval":
        from .evals import run_eval

        sys.exit(
            run_eval(agent, dataset=args.dataset, max_cases=args.max_cases, out=args.out, run_id=args.simulation_run_id)
        )

    import uvicorn
    from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor

    from .app import create_app
    from .identity import make_verifier

    verify = make_verifier(
        s.issuer, s.audience, s.allowed_clients, s.analyst_roles, jwks_url=os.environ.get("OIDC_JWKS_URL") or None
    )
    worker = _worker(s, key, obs, vault)
    app = create_app(agent, verify, worker=worker)
    FastAPIInstrumentor.instrument_app(app, excluded_urls="healthz,readyz")
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", "8080")), log_level="warning")  # noqa: S104


def _worker(s: object, key: object, obs: object, vault: object) -> object | None:  # pragma: no cover
    """Worker autônomo numa thread: Investigador e Keycloak próprios (outro event loop)."""
    import dataclasses
    import threading

    from .agent import Investigador
    from .config import WorkerSettings
    from .identity import Keycloak, creds_from_vault
    from .tools import load_allowlist
    from .worker import Worker

    ws = WorkerSettings()
    if not ws.enabled:
        return None
    creds = creds_from_vault(vault, f"{s.vault_prefix}/keycloak-autonomo")  # type: ignore[attr-defined]
    if creds is None:
        logging.getLogger("securebank_agent").error("worker: client agente-autonomo sem segredo no Vault")
        return None
    kc = Keycloak(
        token_url=s.issuer.rstrip("/") + "/protocol/openid-connect/token",  # type: ignore[attr-defined]
        assistente=None,
        investigador=creds,
    )
    # O laço do LLM ganha uma folga menor que o orçamento total do worker (sobra para a proposta).
    ws_agent = dataclasses.replace(s, timeout_s=min(s.timeout_s, max(ws.timeout_s - 30, 30)))  # type: ignore[call-arg]
    allow = load_allowlist()
    agent = Investigador(ws_agent, kc, key, allow, obs)  # type: ignore[arg-type]
    w = Worker(s, ws, agent, kc, allow)  # type: ignore[arg-type]

    def loop() -> None:
        import time

        while True:  # o consumidor caiu (Kafka fora)? Reabre depois de uma pausa.
            try:
                w.run()
            except Exception:
                logging.getLogger("securebank_agent").exception("worker: laço caiu; reabrindo em 5 s")
            time.sleep(5)

    threading.Thread(target=loop, name="agente-worker", daemon=True).start()
    return w


if __name__ == "__main__":
    main()
