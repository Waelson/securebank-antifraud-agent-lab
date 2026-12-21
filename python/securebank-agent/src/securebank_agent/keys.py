"""Chave da OpenAI lida do Vault e relida a cada minuto (``make vault-openai`` vale sem reiniciar)."""

from __future__ import annotations

import logging
import threading
import time
from typing import Any

log = logging.getLogger("securebank_agent")


class VaultKey:
    def __init__(self, vault: Any, path: str, interval: float = 60.0):
        self.vault, self.path, self.interval = vault, path, interval
        self.key = ""
        self.lock = threading.Lock()

    def refresh(self) -> None:
        from hvac.exceptions import InvalidPath

        try:
            key = self._read()
        except InvalidPath:  # segredo não gravado: modelo roteirizado local
            key = ""
        except Exception as exc:
            # Token do AppRole vencido (TTL de 1 h): novo login. Falhou de novo? Mantém a chave atual.
            try:
                self.vault.login(retries=1)
                key = self._read()
            except InvalidPath:
                key = ""
            except Exception:
                log.warning("Vault indisponível (%s): mantendo a chave atual", type(exc).__name__)
                return
        with self.lock:
            if bool(key) != bool(self.key):
                log.info("modelo do agente: %s", "OpenAI" if key else "roteirizado local (sem chave)")
            self.key = key

    def _read(self) -> str:
        return self.vault.kv(self.path).get("api_key", "")

    def __call__(self) -> str:
        with self.lock:
            return self.key

    def watch(self) -> None:
        def loop() -> None:
            while True:
                time.sleep(self.interval)
                self.refresh()

        threading.Thread(target=loop, daemon=True, name="vault-openai").start()
