"""Leitura do Model Registry do MLflow pela API REST, sem o pacote mlflow.

A inferência só precisa resolver um alias (champion, challenger) para uma versão e baixar
o bundle dela pelo proxy de artefatos do servidor (``--serve-artifacts``). Usar a REST
deixa a imagem de inferência leve e o caminho explícito.
"""

from __future__ import annotations

import tempfile
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote

import httpx

from .model import MODEL_NAME, Bundle

FILES = ("model.json", "calibrator.json", "meta.json")


@dataclass
class Resolved:
    version: str
    run_id: str
    source: str


class Registry:
    def __init__(self, tracking_uri: str, timeout: float = 10.0) -> None:
        self.base = tracking_uri.rstrip("/")
        self.http = httpx.Client(timeout=timeout)

    def resolve(self, alias: str, name: str = MODEL_NAME) -> Resolved | None:
        r = self.http.get(f"{self.base}/api/2.0/mlflow/registered-models/alias", params={"name": name, "alias": alias})
        if r.status_code in (400, 404):
            return None
        r.raise_for_status()
        mv = r.json()["model_version"]
        return Resolved(version=str(mv["version"]), run_id=mv.get("run_id", ""), source=mv["source"])

    def _artifact_url(self, source: str, file: str) -> str:
        # source = mlflow-artifacts:/<experimento>/<run>/artifacts/bundle
        prefix = "mlflow-artifacts:"
        if not source.startswith(prefix):
            raise ValueError(f"fonte de artefato não suportada: {source} (use --serve-artifacts no MLflow)")
        path = source[len(prefix) :].lstrip("/")
        return f"{self.base}/api/2.0/mlflow-artifacts/artifacts/{quote(path)}/{file}"

    def download(self, res: Resolved, dest: str | Path | None = None) -> Path:
        d = Path(dest or tempfile.mkdtemp(prefix=f"bundle-v{res.version}-"))
        d.mkdir(parents=True, exist_ok=True)
        for f in FILES:
            r = self.http.get(self._artifact_url(res.source, f))
            r.raise_for_status()
            (d / f).write_bytes(r.content)
        return d

    def load(self, alias: str) -> tuple[Bundle, Resolved] | None:
        res = self.resolve(alias)
        if res is None:
            return None
        b = Bundle.load(self.download(res))
        b.meta["model_version"] = f"{MODEL_NAME}/v{res.version}"
        return b, res
