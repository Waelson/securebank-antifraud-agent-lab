"""Leitura do dataset gerado pelo simulador (``simulator dataset``) e cálculo das features
em ordem de relógio, com o estado em memória: o caminho offline da feature store."""

from __future__ import annotations

import gzip
import json
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np

from . import features
from .store import MemoryStore


def read_rows(path: str | Path) -> Iterator[dict[str, Any]]:
    opener = gzip.open if str(path).endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


@dataclass
class Frame:
    """Matriz de features e metadados de cada linha (mesma ordem)."""

    X: np.ndarray  # float32 [n, len(FEATURES)]
    y: np.ndarray  # int8 [n]
    ts: np.ndarray  # float64, epoch s (relógio simulado)
    segment: np.ndarray  # str
    scenario: np.ndarray  # str
    amount: np.ndarray  # int64, centavos
    flagged: np.ndarray  # bool: chave marcada (regra dura, bloqueia antes do modelo)
    step_up_response: np.ndarray  # str: o que o "cliente" responde no step-up

    def __len__(self) -> int:
        return len(self.y)

    def subset(self, mask: np.ndarray) -> Frame:
        return Frame(*(getattr(self, f)[mask] for f in self.__dataclass_fields__))


def build_frame(rows: Iterator[dict[str, Any]], store: MemoryStore | None = None, chunk: int = 65536) -> Frame:
    """Percorre as linhas em ordem: calcula as features com o estado ANTES da transação e
    só então aplica a transação ao estado. A matriz cresce em blocos de float32 (o treino
    cabe em ~1 GB de memória com meses de dados)."""
    store = store or MemoryStore()
    nf = len(features.FEATURES)
    X = np.empty((chunk, nf), dtype=np.float32)
    y: list[int] = []
    tss: list[float] = []
    seg: list[str] = []
    scen: list[str] = []
    amt: list[int] = []
    flg: list[bool] = []
    sur: list[str] = []
    n = 0
    for row in rows:
        c, p = store.get(row["customer_id"], row["destination"]["pix_key"])
        if n == len(X):
            X = np.concatenate([X, np.empty((chunk, nf), dtype=np.float32)])
        X[n] = features.vector(features.compute(row, c, p))
        n += 1
        store.apply(row)
        y.append(int(row.get("label", 0)))
        tss.append(features.ts(row["requested_at"]) or 0.0)
        seg.append(row["segment"])
        scen.append(row.get("scenario_id", ""))
        amt.append(int(row["amount_cents"]))
        flg.append(bool(row["destination"].get("flagged")))
        sur.append(row.get("step_up_response") or ("deny" if row.get("label") else "confirm"))
    return Frame(
        X=X[:n].copy(),
        y=np.asarray(y, dtype=np.int8),
        ts=np.asarray(tss),
        segment=np.asarray(seg),
        scenario=np.asarray(scen),
        amount=np.asarray(amt, dtype=np.int64),
        flagged=np.asarray(flg, dtype=bool),
        step_up_response=np.asarray(sur),
    )
