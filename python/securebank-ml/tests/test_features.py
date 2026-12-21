import math

from securebank_ml import features
from securebank_ml.store import MemoryStore


def test_ordem_das_features_e_vetor(stream):
    f = features.compute(stream[0], None, None)
    assert list(f) == features.FEATURES
    assert len(features.vector(f)) == len(features.FEATURES)
    assert all(isinstance(v, float) and math.isfinite(v) for v in f.values())


def test_timestamp_com_nanossegundos_do_go():
    assert features.ts("2026-06-01T03:00:00.123456789Z") == features.ts("2026-06-01T03:00:00.123456Z")
    assert features.ts("2026-06-01T00:00:00-03:00") == features.ts("2026-06-01T03:00:00Z")


def test_point_in_time_a_propria_transacao_nao_entra(stream):
    """Aplicar a transação antes de calcular (o evento do Kafka chegou primeiro) não muda nada."""
    store = MemoryStore()
    for row in stream[:300]:
        c, p = store.get(row["customer_id"], row["destination"]["pix_key"])
        before = features.compute(row, c, p)
        store.apply(row)
        c, p = store.get(row["customer_id"], row["destination"]["pix_key"])
        assert features.compute(row, c, p) == before


def test_recebedor_novo_e_conhecido(stream):
    row = dict(stream[0])
    store = MemoryStore()
    assert (
        features.compute(row, *store.get(row["customer_id"], row["destination"]["pix_key"]))["payee_new_for_customer"]
        == 1
    )
    store.apply(row)
    later = dict(row, transfer_id="x", requested_at="2026-06-30T12:00:00Z")
    f = features.compute(later, *store.get(row["customer_id"], row["destination"]["pix_key"]))
    assert f["payee_new_for_customer"] == 0
    assert f["customer_history_n"] == 1


def test_chave_pix_nao_fica_em_claro(stream):
    store = MemoryStore()
    for row in stream[:50]:
        store.apply(row)
    dump = repr(store.customers) + repr(store.payees)
    assert "chave-" not in dump and "laranja" not in dump


def test_estado_limitado(stream):
    store = MemoryStore()
    for i, row in enumerate(stream * 3):
        store.apply(dict(row, transfer_id=f"r{i}", customer_id="c1"))
    c = store.customers["c1"]
    assert len(c["tx"]) <= features.MAX_CUSTOMER_TX
    assert len(c["payees"]) <= features.MAX_CUSTOMER_PAYEES
    assert len(c["devices"]) <= features.MAX_CUSTOMER_DEVICES
