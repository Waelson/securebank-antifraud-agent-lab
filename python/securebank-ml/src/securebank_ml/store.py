"""Onde o estado das features mora: em memória (treino) ou no Redis (online).

Chaves no Redis (o gateway Go lê as duas primeiras com um MGET):

- ``fs:c:<customer_id>``   estado do cliente (JSON)
- ``fs:p:<hash da chave>`` estado do recebedor (JSON); a chave PIX não vai em claro
- ``fs:seen:<transfer_id>`` marca de evento já aplicado (o Kafka entrega pelo menos uma vez)
"""

from __future__ import annotations

import json
from typing import Any

from . import features

CUSTOMER_PREFIX = "fs:c:"
PAYEE_PREFIX = "fs:p:"
SEEN_PREFIX = "fs:seen:"
STATE_TTL_S = 14 * 86400  # relógio real; o estado em si guarda só 8 dias do relógio da transação


def customer_key(customer_id: str) -> str:
    return CUSTOMER_PREFIX + customer_id


def payee_key(pix_key: str) -> str:
    return PAYEE_PREFIX + features.key_hash(pix_key)


class MemoryStore:
    """Estado em memória, para o replay offline do dataset."""

    def __init__(self) -> None:
        self.customers: dict[str, dict[str, Any]] = {}
        self.payees: dict[str, dict[str, Any]] = {}

    def get(self, customer_id: str, pix_key: str) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        return self.customers.get(customer_id), self.payees.get(features.key_hash(pix_key))

    def apply(self, req: dict[str, Any]) -> None:
        c, p = self.get(req["customer_id"], req["destination"]["pix_key"])
        c, p = features.apply(req, c, p)
        self.customers[req["customer_id"]] = c
        self.payees[features.key_hash(req["destination"]["pix_key"])] = p


class RedisStore:
    """Estado no Redis, atualizado pelo consumidor da feature store."""

    def __init__(self, client: Any) -> None:
        self.r = client

    def get(self, customer_id: str, pix_key: str) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        raw_c, raw_p = self.r.mget([customer_key(customer_id), payee_key(pix_key)])
        return (json.loads(raw_c) if raw_c else None), (json.loads(raw_p) if raw_p else None)

    def apply(self, req: dict[str, Any], transfer_id: str, retries: int = 20) -> bool:
        """Aplica a transação uma única vez (idempotente por transfer_id). Devolve False se
        o evento já tinha sido aplicado. WATCH/MULTI garante que dois consumidores não
        sobrescrevem a atualização um do outro."""
        import redis

        ck, pk, sk = (
            customer_key(req["customer_id"]),
            payee_key(req["destination"]["pix_key"]),
            SEEN_PREFIX + transfer_id,
        )
        for _ in range(retries):
            with self.r.pipeline(transaction=True) as pipe:
                try:
                    pipe.watch(ck, pk, sk)
                    if pipe.exists(sk):
                        pipe.unwatch()
                        return False
                    raw_c, raw_p = pipe.mget([ck, pk])
                    c, p = features.apply(
                        req, json.loads(raw_c) if raw_c else None, json.loads(raw_p) if raw_p else None
                    )
                    pipe.multi()
                    pipe.set(ck, json.dumps(c, separators=(",", ":")), ex=STATE_TTL_S)
                    pipe.set(pk, json.dumps(p, separators=(",", ":")), ex=STATE_TTL_S)
                    pipe.set(sk, b"1", ex=STATE_TTL_S)
                    pipe.execute()
                    return True
                except redis.WatchError:
                    continue
        raise RuntimeError(f"feature store: conflito persistente ao aplicar {transfer_id}")
