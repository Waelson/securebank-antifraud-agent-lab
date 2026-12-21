"""Métricas, calibração isotônica e faixas de score, só com numpy (a imagem de inferência
não precisa de scikit-learn nem de scipy)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import numpy as np

DECISIONS = ("APPROVED", "APPROVED_FLAGGED", "STEP_UP", "BLOCKED")


def average_precision(y: np.ndarray, s: np.ndarray) -> float:
    """AUC-PR (average precision, como no scikit-learn)."""
    y = np.asarray(y).astype(bool)
    if y.sum() == 0:
        return float("nan")
    order = np.argsort(-s, kind="mergesort")
    ys, ss = y[order], s[order]
    tp = np.cumsum(ys)
    fp = np.cumsum(~ys)
    # um ponto por limiar distinto
    last = np.r_[np.diff(ss) != 0, True]
    tp, fp = tp[last], fp[last]
    precision = tp / (tp + fp)
    recall = tp / y.sum()
    return float(np.sum(np.diff(np.r_[0.0, recall]) * precision))


def roc_auc(y: np.ndarray, s: np.ndarray) -> float:
    y = np.asarray(y).astype(bool)
    n1, n0 = y.sum(), (~y).sum()
    if n1 == 0 or n0 == 0:
        return float("nan")
    ranks = _rankdata(s)
    return float((ranks[y].sum() - n1 * (n1 + 1) / 2) / (n1 * n0))


def _rankdata(a: np.ndarray) -> np.ndarray:
    order = np.argsort(a, kind="mergesort")
    ranks = np.empty(len(a), dtype=np.float64)
    sa = a[order]
    i = 0
    n = len(a)
    while i < n:
        j = i
        while j + 1 < n and sa[j + 1] == sa[i]:
            j += 1
        ranks[order[i : j + 1]] = (i + j) / 2 + 1
        i = j + 1
    return ranks


def brier(y: np.ndarray, p: np.ndarray) -> float:
    return float(np.mean((p - y) ** 2))


@dataclass
class Isotonic:
    """Calibração isotônica (PAV). Guarda só os pontos de quebra: a inferência aplica com
    np.interp, igual ao IsotonicRegression(out_of_bounds="clip")."""

    x: np.ndarray
    y: np.ndarray

    @classmethod
    def fit(cls, p: np.ndarray, y: np.ndarray, smoothing: float = 1.0) -> Isotonic:
        """PAV com suavização: cada bloco vira (fraudes + a·taxa_base) / (n + a). Sem isso um
        bloco com 30 fraudes em 30 viraria probabilidade 1,0, confiança que 30 exemplos
        não sustentam. Depois da suavização a curva volta a ser monotônica (máximo acumulado)."""
        order = np.argsort(p, kind="mergesort")
        xs, ys = p[order].astype(np.float64), y[order].astype(np.float64)
        # agrupa valores de x iguais
        ux, idx = np.unique(xs, return_index=True)
        sums = np.add.reduceat(ys, idx)
        counts = np.diff(np.r_[idx, len(xs)]).astype(np.float64)
        # pool adjacent violators
        vals, wts, lo = [], [], []
        for i in range(len(ux)):
            vals.append(sums[i] / counts[i])
            wts.append(counts[i])
            lo.append(i)
            while len(vals) > 1 and vals[-2] >= vals[-1]:  # empates também: blocos maiores
                w = wts[-2] + wts[-1]
                v = (vals[-2] * wts[-2] + vals[-1] * wts[-1]) / w
                vals[-2:], wts[-2:] = [v], [w]
                lo.pop()
        prior = float(ys.mean()) if len(ys) else 0.0
        vals = [(v * w + smoothing * prior) / (w + smoothing) for v, w in zip(vals, wts, strict=True)]
        vals = list(np.maximum.accumulate(vals)) if vals else vals
        # pontos de quebra: começo e fim de cada bloco
        bx, by = [], []
        bounds = [*lo, len(ux)]
        for k in range(len(vals)):
            a, b = bounds[k], bounds[k + 1] - 1
            bx.extend([ux[a], ux[b]] if b > a else [ux[a]])
            by.extend([vals[k], vals[k]] if b > a else [vals[k]])
        return cls(np.asarray(bx), np.asarray(by))

    def __call__(self, p: np.ndarray | float) -> np.ndarray:
        return np.interp(p, self.x, self.y)

    def to_dict(self) -> dict[str, list[float]]:
        return {"x": [float(v) for v in self.x], "y": [float(v) for v in self.y]}

    @classmethod
    def from_dict(cls, d: dict[str, list[float]]) -> Isotonic:
        return cls(np.asarray(d["x"], dtype=np.float64), np.asarray(d["y"], dtype=np.float64))


# ------------------------------------------------------------------ faixas por segmento


def decide(score: np.ndarray, segment: np.ndarray, bands: dict[str, dict[str, float]]) -> np.ndarray:
    """Mesma regra do gateway Go (services/fraud/bands.go)."""
    out = np.full(len(score), "APPROVED", dtype=object)
    for seg in np.unique(segment):
        b = bands.get(str(seg)) or bands["varejo"]
        m = segment == seg
        s = score[m]
        d = np.where(
            s >= b["block"],
            "BLOCKED",
            np.where(s >= b["step_up"], "STEP_UP", np.where(s >= b["flag"], "APPROVED_FLAGGED", "APPROVED")),
        )
        out[m] = d
    return out


def outcome(decision: np.ndarray, flagged: np.ndarray, step_up_response: np.ndarray) -> dict[str, np.ndarray]:
    """Regra dura primeiro (chave marcada bloqueia); STEP_UP só segura quem não confirma."""
    dec = np.where(flagged, "BLOCKED", decision)
    stopped = (dec == "BLOCKED") | ((dec == "STEP_UP") & (step_up_response != "confirm"))
    return {"decision": dec, "stopped": stopped}


def policy_report(
    score: np.ndarray,
    y: np.ndarray,
    segment: np.ndarray,
    amount: np.ndarray,
    flagged: np.ndarray,
    step_up_response: np.ndarray,
    bands: dict[str, dict[str, float]],
) -> dict[str, Any]:
    """Os números do critério de pronto para um conjunto de faixas.

    - alert_rate: fração das transações que não saem APPROVED (marcadas, step-up ou bloqueio);
    - recall_stop ("recall no bloqueio"): fração das fraudes barradas na hora (BLOCKED) ou
      no step-up (STEP_UP que o cliente não confirma);
    - recall_block_only: só as BLOCKED;
    - saved_cents: valor das fraudes barradas; lost_cents: valor das que passaram.
    """
    o = outcome(decide(score, segment, bands), flagged, step_up_response)
    dec, stopped = o["decision"], o["stopped"]
    fraud = y.astype(bool)
    rep: dict[str, Any] = {
        "transactions": int(len(y)),
        "frauds": int(fraud.sum()),
        "alert_rate": float(np.mean(dec != "APPROVED")),
        "recall_stop": float(stopped[fraud].mean()) if fraud.any() else float("nan"),
        "recall_block_only": float((dec[fraud] == "BLOCKED").mean()) if fraud.any() else float("nan"),
        "legit_step_up_or_block_rate": float(np.isin(dec[~fraud], ["STEP_UP", "BLOCKED"]).mean())
        if (~fraud).any()
        else float("nan"),
        "legit_blocked": int(((dec == "BLOCKED") & ~fraud).sum()),
        "saved_cents": int(amount[fraud & stopped].sum()),
        "lost_cents": int(amount[fraud & ~stopped].sum()),
        "by_decision": {d: int((dec == d).sum()) for d in DECISIONS},
        "by_segment": {},
    }
    for seg in np.unique(segment):
        m = segment == seg
        f = fraud & m
        rep["by_segment"][str(seg)] = {
            "alert_rate": float(np.mean(dec[m] != "APPROVED")),
            "recall_stop": float(stopped[f].mean()) if f.any() else None,
            "frauds": int(f.sum()),
        }
    return rep


def _cut_for_recall(score: np.ndarray, y: np.ndarray, recall: float) -> float:
    """Maior corte t com recall(score >= t) >= recall."""
    fs = np.sort(score[y.astype(bool)])[::-1]
    if len(fs) == 0:
        return 0.5
    k = int(np.ceil(recall * len(fs))) - 1
    return float(fs[min(max(k, 0), len(fs) - 1)])


def _cut_for_rate(score: np.ndarray, rate: float) -> float:
    """Menor corte t com fração(score >= t) <= rate."""
    s = np.sort(score)[::-1]
    k = int(np.floor(rate * len(s)))
    if k >= len(s):
        return 0.0
    return float(np.nextafter(s[k], 1.0))


def _cut_for_probability(score: np.ndarray, prob: float) -> float:
    """Menor valor de score calibrado >= prob presente nos dados (com a calibração, o
    score já é a probabilidade de fraude; os valores formam patamares)."""
    above = score[score >= prob]
    return float(above.min()) if len(above) else prob


def propose_bands(
    score: np.ndarray,
    y: np.ndarray,
    segment: np.ndarray,
    *,
    target_recall: float = 0.88,
    max_alert_rate: float = 0.045,
    block_probability: float = 0.9,
    groups: dict[str, list[str]] | None = None,
) -> dict[str, dict[str, float]]:
    """Cortes por segmento a partir dos scores calibrados (conjunto de calibração).

    - block: probabilidade calibrada de ``block_probability`` (bloquear sem perguntar só
      quando é quase certo que é fraude);
    - step_up: o maior corte que ainda barra ``target_recall`` das fraudes (bloqueio +
      step-up), nunca acima do block;
    - flag: o corte que deixa ``max_alert_rate`` das transações fora do APPROVED, nunca
      acima do step_up.

    Quando dois cortes coincidem, o de baixo fica 0,001 abaixo (a faixa do meio fica vazia):
    é o modelo dizendo que, nesse segmento, não há meio-termo.
    As metas têm folga sobre o critério (85% e 5%) para aguentar a variação no teste.
    ``groups``: PJ usa os cortes do Alta Renda (decisão do documento de arquitetura).
    """
    groups = groups or {"varejo": ["varejo"], "alta_renda": ["alta_renda", "pj"]}
    out: dict[str, dict[str, float]] = {}
    gap = 0.001
    for name, members in groups.items():
        m = np.isin(segment, members)
        s, yy = score[m], y[m]
        block = min(_cut_for_probability(s, block_probability), 1.0)
        step_up = min(_cut_for_recall(s, yy, target_recall), block - gap)
        flag = min(_cut_for_rate(s, max_alert_rate), step_up - gap)
        out[name] = {"flag": round(max(flag, 0.0), 4), "step_up": round(step_up, 4), "block": round(block, 4)}
    out["pj"] = dict(out.get("pj", out["alta_renda"]))
    return out


def psi_reference(score: np.ndarray, bins: int = 10) -> dict[str, list[float]]:
    """Bordas por quantil e a distribuição de referência, para o PSI online."""
    edges = np.unique(np.quantile(score, np.linspace(0, 1, bins + 1)[1:-1]))
    counts = np.bincount(np.searchsorted(edges, score, side="right"), minlength=len(edges) + 1)
    return {"edges": [float(e) for e in edges], "expected": [float(c) for c in counts / counts.sum()]}


def psi(expected: np.ndarray, actual_counts: np.ndarray, eps: float = 1e-4) -> float:
    a = actual_counts / max(actual_counts.sum(), 1)
    e = np.clip(expected, eps, None)
    a = np.clip(a, eps, None)
    return float(np.sum((a - e) * np.log(a / e)))
