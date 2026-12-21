import numpy as np
from securebank_ml import metrics as M


def test_average_precision_e_auc():
    y = np.array([0, 0, 1, 1])
    s = np.array([0.1, 0.4, 0.35, 0.8])
    assert abs(M.average_precision(y, s) - 0.8333) < 1e-3  # mesmo valor do scikit-learn
    assert abs(M.roc_auc(y, s) - 0.75) < 1e-9


def test_isotonica_monotonica_e_calibrada():
    rng = np.random.default_rng(0)
    p = rng.random(20000)
    y = (rng.random(20000) < p**3).astype(int)
    iso = M.Isotonic.fit(p, y)
    grid = np.linspace(0, 1, 101)
    out = iso(grid)
    assert np.all(np.diff(out) >= -1e-12)
    assert abs(iso(np.array([0.5]))[0] - 0.125) < 0.05
    back = M.Isotonic.from_dict(iso.to_dict())
    assert np.allclose(back(grid), out)


def test_faixas_e_decisao():
    bands = {
        "varejo": {"flag": 0.01, "step_up": 0.1, "block": 0.9},
        "alta_renda": {"flag": 0.02, "step_up": 0.1, "block": 0.9},
        "pj": {"flag": 0.02, "step_up": 0.1, "block": 0.9},
    }
    d = M.decide(
        np.array([0.005, 0.015, 0.015, 0.5, 0.95]), np.array(["varejo", "varejo", "pj", "pj", "varejo"]), bands
    )
    assert list(d) == ["APPROVED", "APPROVED_FLAGGED", "APPROVED", "STEP_UP", "BLOCKED"]
    o = M.outcome(
        d, np.array([True, False, False, False, False]), np.array(["deny", "deny", "deny", "confirm", "deny"])
    )
    assert list(o["decision"]) == ["BLOCKED", "APPROVED_FLAGGED", "APPROVED", "STEP_UP", "BLOCKED"]
    assert list(o["stopped"]) == [True, False, False, False, True]  # quem confirma o step-up passa


def test_proposta_de_faixas_ordenada():
    rng = np.random.default_rng(1)
    y = (rng.random(50000) < 0.02).astype(int)
    s = np.clip(np.where(y == 1, rng.beta(5, 1, 50000), rng.beta(1, 30, 50000)), 0, 1)
    seg = rng.choice(["varejo", "alta_renda", "pj"], 50000)
    bands = M.propose_bands(s, y, seg)
    for b in bands.values():
        assert 0 <= b["flag"] < b["step_up"] < b["block"] <= 1
    rep = M.policy_report(
        s, y, seg, np.ones(50000, dtype=np.int64), np.zeros(50000, bool), np.full(50000, "deny"), bands
    )
    assert rep["alert_rate"] <= 0.05 and rep["recall_stop"] >= 0.85


def test_psi():
    rng = np.random.default_rng(2)
    ref = M.psi_reference(rng.random(10000))
    edges = np.asarray(ref["edges"])
    same = np.bincount(np.searchsorted(edges, rng.random(5000), side="right"), minlength=len(edges) + 1)
    shifted = np.bincount(np.searchsorted(edges, rng.random(5000) ** 3, side="right"), minlength=len(edges) + 1)
    assert M.psi(np.asarray(ref["expected"]), same) < 0.02
    assert M.psi(np.asarray(ref["expected"]), shifted) > 0.25
