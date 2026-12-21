import gzip
import json

from securebank_ml import labels as L
from securebank_ml.dataset import build_frame, read_rows


def _req(tid, scen, ts, dest=True, key="chave-1"):
    d = {
        "transfer_id": tid,
        "customer_id": "cli-1",
        "source_account_id": "acc-1",
        "segment": "varejo",
        "amount_cents": 15000,
        "device_id": "dev-1",
        "geo": {"lat": -23.5, "lon": -46.6},
        "scenario_id": scen,
        "requested_at": ts,
        "account_created_at": "2025-01-01T00:00:00Z",
    }
    if dest:
        d["destination"] = {
            "pix_key": key,
            "key_type": "email",
            "holder_type": "pf",
            "key_created_at": "2026-06-01T00:00:00Z",
            "flagged": False,
        }
    return d


def test_rotulo_do_analista_tem_prioridade(tmp_path):
    labels = {"trafego-normal": 0, "conta-laranja": 1}
    requested = [
        _req("t2", "conta-laranja", "2026-06-02T10:00:00Z"),
        _req("t1", "trafego-normal", "2026-06-02T09:00:00Z"),
        _req("t3", "trafego-normal", "2026-06-02T11:00:00Z"),
        _req("t4", "", "2026-06-02T12:00:00Z"),  # sem cenário e sem caso: fica de fora
        _req("t5", "trafego-normal", "2026-06-02T13:00:00Z", dest=False),  # evento 1.0
        _req("t1", "trafego-normal", "2026-06-02T09:00:00Z"),  # duplicada
    ]
    decided = {
        "t2": {"transfer_id": "t2", "case_id": "c2", "outcome": "fraud", "typology": "conta_laranja"},
        "t3": {"transfer_id": "t3", "case_id": "c3", "outcome": "fraud"},  # analista discorda do cenário
    }
    rows, rep = L.build(requested, decided, labels)
    assert [r["transfer_id"] for r in rows] == ["t1", "t2", "t3"]  # ordem de relógio
    assert [r["label"] for r in rows] == [0, 1, 1]
    assert [r["label_source"] for r in rows] == ["cenario", "analista", "analista"]
    assert rows[1]["typology"] == "conta_laranja"
    assert rep["analista_vs_cenario"] == {"concorda": 1, "discorda": 1}
    assert rep["concordancia"] == 0.5
    assert rep["puladas"] == {"sem_rotulo": 1, "sem_destination_1.0": 1, "duplicada": 1}

    out = tmp_path / "live.jsonl.gz"
    L.write(rows, out)
    with gzip.open(out, "rt") as f:
        assert len([json.loads(x) for x in f]) == 3
    # o arquivo é lido pelo mesmo caminho do treino
    fr = build_frame(read_rows(out))
    assert len(fr) == 3 and list(fr.y) == [0, 1, 1]
