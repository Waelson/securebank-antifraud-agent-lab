"""Gerador de transações sintéticas para os testes (sem depender do dataset do simulador)."""

from __future__ import annotations

import random
from datetime import UTC, datetime, timedelta

import pytest


def make_stream(n: int = 600, seed: int = 7) -> list[dict]:
    rnd = random.Random(seed)
    start = datetime(2026, 6, 1, 3, 0, tzinfo=UTC)
    customers = [f"00000000-0000-4000-8000-{i:012d}" for i in range(25)]
    payees = [f"chave-{i}" for i in range(40)] + ["laranja-1", "laranja-2"]
    t = start
    rows = []
    for i in range(n):
        t += timedelta(seconds=rnd.expovariate(1 / 240))
        fraud = rnd.random() < 0.05
        cust = rnd.choice(customers)
        key = rnd.choice(payees[-2:]) if fraud else rnd.choice(payees[:40])
        created = t - (timedelta(hours=rnd.randint(1, 200)) if fraud else timedelta(days=rnd.randint(30, 900)))
        rows.append(
            {
                "transfer_id": f"t-{i}",
                "customer_id": cust,
                "account_id": cust,
                "segment": rnd.choice(["varejo", "varejo", "alta_renda", "pj"]),
                "amount_cents": rnd.randint(500, 900_000) if fraud else rnd.randint(100, 60_000),
                "account_created_at": (start - timedelta(days=400)).isoformat().replace("+00:00", "Z"),
                "destination": {
                    "pix_key": key,
                    "key_type": "evp",
                    "ispb": "10000001",
                    "holder_type": "pf",
                    "key_created_at": created.isoformat().replace("+00:00", "Z"),
                    "flagged": False,
                },
                "device": {"id": f"dev-x{i}" if fraud else f"dev-{cust[-3:]}"},
                "geo": {"lat": -23.5 + (5 if fraud else 0), "lon": -46.6},
                # nanossegundos, como o Go serializa
                "requested_at": t.strftime("%Y-%m-%dT%H:%M:%S.%f") + "123Z",
                "label": int(fraud),
                "scenario_id": "conta-laranja" if fraud else "trafego-normal",
                "step_up_response": "deny" if fraud else "confirm",
            }
        )
    return rows


@pytest.fixture
def stream() -> list[dict]:
    return make_stream()
