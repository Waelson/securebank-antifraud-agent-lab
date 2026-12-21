"""Bundle do modelo: o que o treino grava no MLflow e a inferência carrega.

    bundle/model.json        booster do XGBoost (formato JSON, sem pickle)
    bundle/calibrator.json   pontos da calibração isotônica
    bundle/meta.json         features (ordem das colunas), versão, PSI de referência

Os motivos (reasons) saem do TreeSHAP do próprio XGBoost (``pred_contribs``), em unidades
de log-odds do modelo antes da calibração.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
import xgboost as xgb

from . import features
from .metrics import Isotonic

MODEL_NAME = "antifraude-xgb"


@dataclass
class Bundle:
    booster: xgb.Booster
    calibrator: Isotonic
    meta: dict[str, Any]

    @property
    def version(self) -> str:
        return str(self.meta.get("model_version", "dev"))

    def save(self, directory: str | Path) -> None:
        d = Path(directory)
        d.mkdir(parents=True, exist_ok=True)
        self.booster.save_model(d / "model.json")
        (d / "calibrator.json").write_text(json.dumps(self.calibrator.to_dict()))
        (d / "meta.json").write_text(json.dumps(self.meta, indent=2, ensure_ascii=False))

    @classmethod
    def load(cls, directory: str | Path) -> Bundle:
        d = Path(directory)
        booster = xgb.Booster()
        booster.load_model(d / "model.json")
        booster.set_param({"nthread": 1})
        meta = json.loads((d / "meta.json").read_text())
        if meta.get("features") != features.FEATURES:
            raise ValueError("bundle com features diferentes do código atual: treine de novo")
        return cls(booster, Isotonic.from_dict(json.loads((d / "calibrator.json").read_text())), meta)

    def raw(self, X: np.ndarray) -> np.ndarray:
        """Probabilidade do XGBoost, antes da calibração."""
        return self.booster.inplace_predict(X)

    def score(self, X: np.ndarray) -> np.ndarray:
        return np.clip(self.calibrator(self.raw(X)), 0.0, 1.0)

    def explain(self, x: np.ndarray, feats: dict[str, float], top: int = 5) -> list[dict[str, Any]]:
        """Os ``top`` motivos que mais empurraram o score para cima (TreeSHAP)."""
        # nthread=1: sem ele o DMatrix abre o pool OpenMP com todos os núcleos e, com a
        # máquina ocupada, só a construção da matriz de 1 linha passa de 5 ms.
        dm = xgb.DMatrix(x.reshape(1, -1), feature_names=features.FEATURES, nthread=1)
        contribs = self.booster.predict(dm, pred_contribs=True)[0][:-1]  # a última coluna é o viés
        order = np.argsort(-contribs)
        out = []
        for i in order[:top]:
            if contribs[i] <= 0:
                break
            name = features.FEATURES[i]
            out.append(
                {
                    "feature": name,
                    "value": features.display_value(name, feats[name]),
                    "contribution": round(float(contribs[i]), 3),
                }
            )
        return out
