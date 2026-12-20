"""Cliente do Vault com AppRole, como nos serviços Go.

O serviço recebe só o próprio role_id e secret_id em VAULT_APPROLE_DIR (padrão
/vault/approle), escritos pelo job vault-init. Nenhum segredo vem de variável de ambiente.
"""

from __future__ import annotations

import os
import time
from pathlib import Path

import hvac


class VaultClient:
    def __init__(self, addr: str | None = None, approle_dir: str | None = None, mount: str = "secret"):
        self.addr = addr or os.environ.get("VAULT_ADDR", "http://vault:8200")
        self.approle_dir = Path(approle_dir or os.environ.get("VAULT_APPROLE_DIR", "/vault/approle"))
        self.mount = mount
        self._client = hvac.Client(url=self.addr)

    def login(self, retries: int = 30, delay: float = 2.0) -> VaultClient:
        role_id = (self.approle_dir / "role_id").read_text().strip()
        secret_id = (self.approle_dir / "secret_id").read_text().strip()
        last: Exception | None = None
        for _ in range(retries):
            try:
                self._client.auth.approle.login(role_id=role_id, secret_id=secret_id)
                return self
            except Exception as exc:  # Vault ainda subindo
                last = exc
                time.sleep(delay)
        raise RuntimeError(f"vault: login AppRole falhou: {last}")

    def kv(self, path: str) -> dict[str, str]:
        """Lê secret/<path> do KV v2 (ex.: "agent-worker/openai")."""
        resp = self._client.secrets.kv.v2.read_secret_version(
            path=path, mount_point=self.mount, raise_on_deleted_version=True
        )
        return {k: str(v) for k, v in resp["data"]["data"].items()}
