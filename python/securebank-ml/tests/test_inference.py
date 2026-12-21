import numpy as np
import pytest
import xgboost as xgb
from fastapi.testclient import TestClient
from securebank_ml import dataset, features
from securebank_ml.inference import Models, create_app
from securebank_ml.metrics import Isotonic, psi_reference
from securebank_ml.model import Bundle


@pytest.fixture
def bundle(stream, tmp_path):
    fr = dataset.build_frame(iter(stream))
    booster = xgb.train(
        {"objective": "binary:logistic", "max_depth": 3, "nthread": 1},
        xgb.DMatrix(fr.X, label=fr.y, feature_names=features.FEATURES),
        20,
    )
    raw = booster.inplace_predict(fr.X)
    b = Bundle(
        booster,
        Isotonic.fit(raw, fr.y),
        {"features": features.FEATURES, "model_version": "teste/v1", "psi_reference": psi_reference(raw)},
    )
    b.save(tmp_path / "bundle")
    return Bundle.load(tmp_path / "bundle")


def test_score_com_motivos_e_shadow(bundle, stream):
    models = Models(registry=None)
    models.champion = bundle
    models.challenger = bundle
    client = TestClient(create_app(models))
    fraud = next(r for r in stream if r["label"] == 1)
    resp = client.post("/score", json={"request": fraud, "state": {"customer": None, "payee": None}})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert 0 <= body["score"] <= 1
    assert body["model_version"] == "teste/v1"
    assert body["shadow"]["score"] == pytest.approx(body["score"], abs=1e-6)
    assert len(body["reasons"]) <= 5
    for r in body["reasons"]:
        assert r["feature"] in features.FEATURES and r["contribution"] > 0
    assert client.get("/readyz").status_code == 200


def test_sem_modelo_responde_503(stream):
    client = TestClient(create_app(Models(registry=None)))
    assert client.get("/readyz").status_code == 503
    assert client.post("/score", json={"request": stream[0], "state": {}}).status_code == 503


def test_requisicao_invalida_400(bundle):
    models = Models(registry=None)
    models.champion = bundle
    client = TestClient(create_app(models))
    assert client.post("/score", json={"request": {"amount_cents": 10}, "state": {}}).status_code == 400


def test_bundle_recusa_features_diferentes(bundle, tmp_path):
    bundle.meta["features"] = ["outra"]
    bundle.save(tmp_path / "b2")
    with pytest.raises(ValueError):
        Bundle.load(tmp_path / "b2")


def test_psi_do_champion(bundle, stream):
    models = Models(registry=None)
    models.champion = bundle
    fr = dataset.build_frame(iter(stream))
    for s in bundle.raw(fr.X):
        models.recent.append(float(s))
    assert models.psi() is not None and np.isfinite(models.psi())


def test_motivos_so_acima_do_corte(bundle, stream):
    models = Models(registry=None)
    models.champion = bundle
    client = TestClient(create_app(models))
    body = client.post("/score", json={"request": stream[0], "state": {}, "explain_min_score": 1.01}).json()
    assert body["reasons"] == []
