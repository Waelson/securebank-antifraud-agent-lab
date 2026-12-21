"""Paridade online x offline: as features da mesma transação calculadas pelo replay em
memória (treino) e pelo caminho online (consumidor Kafka -> Redis -> gateway -> inferência)
são iguais, mesmo com eventos duplicados e com o evento chegando antes da avaliação."""

import json
import random

import fakeredis
from securebank_ml import dataset, features
from securebank_ml.featurestore import to_request
from securebank_ml.store import RedisStore


def _event_data(row: dict) -> dict:
    """O que o core publica em pix.transfer.requested (contracts/events)."""
    return {
        "transfer_id": row["transfer_id"],
        "source_account_id": row["account_id"],
        "customer_id": row["customer_id"],
        "segment": row["segment"],
        "destination_pix_key": row["destination"]["pix_key"],
        "amount_cents": row["amount_cents"],
        "device_id": row["device"]["id"],
        "geo": row["geo"],
        "scenario_id": row["scenario_id"],
        "requested_at": row["requested_at"],
    }


def test_features_online_iguais_as_offline(stream):
    offline = dataset.build_frame(iter(stream))
    r = fakeredis.FakeRedis()
    online = RedisStore(r)
    rnd = random.Random(3)
    for i, row in enumerate(stream):
        ev = to_request(_event_data(row))
        # Às vezes o consumidor aplica o evento antes de a avaliação acontecer.
        if rnd.random() < 0.5:
            assert online.apply(ev, row["transfer_id"]) is True
        # O gateway lê o estado do Redis (MGET) e manda o JSON para a inferência.
        c, p = online.get(row["customer_id"], row["destination"]["pix_key"])
        c, p = json.loads(json.dumps(c)), json.loads(json.dumps(p))
        vec = features.vector(features.compute(row, c, p))
        assert vec == [float(v) for v in offline.X[i]] or all(
            abs(a - b) < 1e-3 * max(1, abs(b)) for a, b in zip(vec, offline.X[i].tolist(), strict=True)
        ), f"linha {i}: online {vec} offline {offline.X[i].tolist()}"
        # Depois o evento chega (de novo, se já tinha chegado: at-least-once).
        online.apply(ev, row["transfer_id"])


def test_evento_duplicado_nao_conta_duas_vezes(stream):
    r = fakeredis.FakeRedis()
    online = RedisStore(r)
    ev = to_request(_event_data(stream[0]))
    assert online.apply(ev, "t-0") is True
    assert online.apply(ev, "t-0") is False
    c, _ = online.get(ev["customer_id"], ev["destination"]["pix_key"])
    assert c["n"] == 1


def test_chaves_do_redis_iguais_as_do_gateway_go():
    # O gateway Go monta as mesmas chaves (services/fraud/state_test.go usa este vetor).
    assert features.key_hash("chave-teste@securebank") == "50f8b84447bc02304e4a75474d045974"
