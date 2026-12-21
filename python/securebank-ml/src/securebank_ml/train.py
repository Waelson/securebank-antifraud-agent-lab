"""Treino do modelo antifraude (XGBoost) com registro no MLflow.

    securebank-ml train --dataset /data/dataset.jsonl.gz [--alias auto|champion|challenger]

1. Features em ordem de relógio com o estado em memória (mesmo código do online).
2. Separação temporal: treino (2/3 iniciais, com o último trecho para early stopping),
   calibração (1/6 seguinte) e teste (1/6 final). Nada do futuro entra no passado.
3. ``scale_pos_weight`` = legítimas/fraudes do treino; Optuna procura os hiperparâmetros
   pela AUC-PR do trecho de early stopping.
4. Calibração isotônica no conjunto de calibração: o score vira probabilidade, e as
   faixas por segmento podem ser comparadas entre modelos.
5. Faixas propostas (metas de 5% de alertas e 85% de recall) e o relatório do teste com
   as faixas em vigor (``--bands``) e com as propostas.
6. Cenário fora do treino (``--holdout-scenario``): um segundo modelo é treinado sem ele e
   medido no teste, para saber como o modelo lida com uma tipologia que nunca viu.
7. Tudo vai para o MLflow (parâmetros, métricas, relatórios, bundle) e o bundle é
   registrado em ``antifraude-xgb``. Com ``--alias auto``, o primeiro modelo vira
   ``champion``; os seguintes entram como ``challenger`` (shadow) até alguém promover.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import tempfile
import time
from pathlib import Path
from typing import Any

import numpy as np
import xgboost as xgb

from . import features
from .dataset import Frame, build_frame, read_rows
from .metrics import Isotonic, average_precision, brier, policy_report, propose_bands, psi_reference, roc_auc
from .model import MODEL_NAME, Bundle

log = logging.getLogger("securebank_ml.train")

CRITERIA = {"max_alert_rate": 0.05, "min_recall_stop": 0.85}


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def split(fr: Frame) -> dict[str, np.ndarray]:
    day = (fr.ts - fr.ts.min()) / 86400
    total = float(np.ceil(day.max()))
    t_train, t_calib = total * 4 / 6, total * 5 / 6
    t_es = t_train * 0.85
    return {
        "fit": day < t_es,
        "es": (day >= t_es) & (day < t_train),
        "train": day < t_train,
        "calib": (day >= t_train) & (day < t_calib),
        "test": day >= t_calib,
    }


BASE_PARAMS = {"objective": "binary:logistic", "eval_metric": "aucpr", "tree_method": "hist", "max_bin": 128}


def _fit(
    params: dict[str, Any], X: np.ndarray, y: np.ndarray, Xe: np.ndarray, ye: np.ndarray, rounds: int, nthread: int
) -> xgb.Booster:
    dtr = xgb.DMatrix(X, label=y, feature_names=features.FEATURES, nthread=nthread)
    des = xgb.DMatrix(Xe, label=ye, feature_names=features.FEATURES, nthread=nthread)
    return xgb.train(
        {**BASE_PARAMS, **params, "nthread": nthread},
        dtr,
        rounds,
        evals=[(des, "es")],
        early_stopping_rounds=30,
        verbose_eval=False,
    )


def tune(fr: Frame, s: dict[str, np.ndarray], trials: int, seed: int, nthread: int) -> tuple[dict[str, Any], int]:
    import optuna

    optuna.logging.set_verbosity(optuna.logging.WARNING)
    fit, es = s["fit"], s["es"]
    spw = float((fr.y[fit] == 0).sum() / max(fr.y[fit].sum(), 1))
    best_rounds: dict[int, int] = {}

    def objective(trial: optuna.Trial) -> float:
        params = {
            "scale_pos_weight": spw,
            "max_depth": trial.suggest_int("max_depth", 3, 8),
            "eta": trial.suggest_float("eta", 0.03, 0.3, log=True),
            "min_child_weight": trial.suggest_float("min_child_weight", 1, 30, log=True),
            "subsample": trial.suggest_float("subsample", 0.6, 1.0),
            "colsample_bytree": trial.suggest_float("colsample_bytree", 0.6, 1.0),
            "lambda": trial.suggest_float("lambda", 0.1, 10, log=True),
            "seed": seed,
        }
        b = _fit(params, fr.X[fit], fr.y[fit], fr.X[es], fr.y[es], 600, nthread)
        best_rounds[trial.number] = b.best_iteration + 1
        return average_precision(fr.y[es], b.inplace_predict(fr.X[es], iteration_range=(0, b.best_iteration + 1)))

    study = optuna.create_study(direction="maximize", sampler=optuna.samplers.TPESampler(seed=seed))
    study.optimize(objective, n_trials=trials)
    params = {**study.best_params, "scale_pos_weight": spw, "seed": seed}
    return params, best_rounds[study.best_trial.number]


def train_bundle(
    fr: Frame,
    s: dict[str, np.ndarray],
    params: dict[str, Any],
    rounds: int,
    nthread: int,
    exclude: np.ndarray | None = None,
) -> Bundle:
    """Treina no conjunto de treino (fit + early stopping) e calibra no de calibração."""
    keep = np.ones(len(fr), dtype=bool) if exclude is None else ~exclude
    tr, ca = s["train"] & keep, s["calib"] & keep
    dtr = xgb.DMatrix(fr.X[tr], label=fr.y[tr], feature_names=features.FEATURES, nthread=nthread)
    booster = xgb.train({**BASE_PARAMS, **params, "nthread": nthread}, dtr, rounds)
    raw = booster.inplace_predict(fr.X[ca])
    cal = Isotonic.fit(raw, fr.y[ca])
    return Bundle(booster, cal, {"features": features.FEATURES})


def _report(b: Bundle, fr: Frame, mask: np.ndarray, bands: dict[str, dict[str, float]]) -> dict[str, Any]:
    sub = fr.subset(mask)
    sc = b.score(sub.X)
    rep = policy_report(sc, sub.y, sub.segment, sub.amount, sub.flagged, sub.step_up_response, bands)
    rep["aucpr"] = average_precision(sub.y, sc)
    rep["roc_auc"] = roc_auc(sub.y, sc)
    rep["brier"] = brier(sub.y, sc)
    rep["by_scenario"] = {}
    for scen in np.unique(sub.scenario):
        m = sub.scenario == scen
        r = policy_report(
            sc[m], sub.y[m], sub.segment[m], sub.amount[m], sub.flagged[m], sub.step_up_response[m], bands
        )
        rep["by_scenario"][str(scen)] = {
            "transactions": r["transactions"],
            "by_decision": r["by_decision"],
            "recall_stop": r["recall_stop"] if r["frauds"] else None,
            "alert_rate": r["alert_rate"],
        }
    return rep


def _flat_metrics(prefix: str, rep: dict[str, Any]) -> dict[str, float]:
    out = {}
    for k in (
        "aucpr",
        "roc_auc",
        "brier",
        "alert_rate",
        "recall_stop",
        "recall_block_only",
        "legit_step_up_or_block_rate",
    ):
        if k in rep and rep[k] is not None and not np.isnan(rep[k]):
            out[f"{prefix}_{k}"] = float(rep[k])
    if "saved_cents" in rep:
        out[f"{prefix}_valor_salvo_brl"] = rep["saved_cents"] / 100
        out[f"{prefix}_valor_perdido_brl"] = rep["lost_cents"] / 100
    return out


def run(args: argparse.Namespace) -> dict[str, Any]:
    t0 = time.time()
    log.info("lendo o dataset e calculando as features (estado em memória)", extra={"dataset": args.dataset})
    fr = build_frame(read_rows(args.dataset))
    s = split(fr)
    log.info(
        "features prontas", extra={"linhas": len(fr), "fraudes": int(fr.y.sum()), "segundos": round(time.time() - t0)}
    )

    params, rounds = tune(fr, s, args.trials, args.seed, args.nthread)
    log.info("hiperparâmetros", extra={"params": params, "rounds": rounds})
    bundle = train_bundle(fr, s, params, rounds, args.nthread)

    calib = fr.subset(s["calib"])
    cal_scores = bundle.score(calib.X)
    proposed = propose_bands(cal_scores, calib.y, calib.segment)
    current = json.loads(Path(args.bands).read_text()) if args.bands and Path(args.bands).exists() else None
    current_segments = current["segments"] if current else proposed

    test_proposed = _report(bundle, fr, s["test"], proposed)
    test_current = _report(bundle, fr, s["test"], current_segments)

    holdout: dict[str, Any] | None = None
    if args.holdout_scenario:
        hmask = fr.scenario == args.holdout_scenario
        hb = train_bundle(fr, s, params, rounds, args.nthread, exclude=hmask)
        sub = fr.subset(s["test"])
        hs = hb.score(sub.X)
        m = sub.scenario == args.holdout_scenario
        rep_h = policy_report(
            hs[m], sub.y[m], sub.segment[m], sub.amount[m], sub.flagged[m], sub.step_up_response[m], current_segments
        )
        full = test_current["by_scenario"].get(args.holdout_scenario, {})
        holdout = {
            "scenario": args.holdout_scenario,
            "test_transactions": int(m.sum()),
            "recall_stop_sem_o_cenario_no_treino": rep_h["recall_stop"],
            "recall_stop_com_o_cenario_no_treino": full.get("recall_stop"),
            "by_decision_sem_o_cenario": rep_h["by_decision"],
            "aucpr_teste_todo_sem_o_cenario": average_precision(sub.y, hs),
        }

    test_scores = bundle.score(fr.X[s["test"]])
    bundle.meta.update(
        {
            "model_name": MODEL_NAME,
            "trained_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "params": params,
            "rounds": rounds,
            "psi_reference": psi_reference(test_scores),
            "dataset_sha256": _sha256(args.dataset),
            "feature_state_version": features.FEATURE_STATE_VERSION,
        }
    )

    criteria = {
        "alertas_no_maximo_5pct": test_current["alert_rate"] <= CRITERIA["max_alert_rate"],
        "recall_no_bloqueio_85pct": test_current["recall_stop"] >= CRITERIA["min_recall_stop"],
    }
    summary = {
        "linhas": len(fr),
        "fraudes": int(fr.y.sum()),
        "teste_faixas_em_vigor": {k: v for k, v in test_current.items() if k != "by_scenario"},
        "teste_faixas_propostas": {k: v for k, v in test_proposed.items() if k != "by_scenario"},
        "faixas_propostas": proposed,
        "faixas_em_vigor": current,
        "criterios": criteria,
        "holdout": holdout,
    }
    if args.no_mlflow:
        out = Path(args.output or tempfile.mkdtemp(prefix="securebank-ml-"))
        bundle.meta["model_version"] = "local"
        bundle.save(out / "bundle")
        (out / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False, default=float))
        log.info("treino local salvo (sem MLflow)", extra={"dir": str(out)})
        return summary

    summary["registro"] = log_to_mlflow(args, fr, bundle, params, rounds, summary, test_current, test_proposed, holdout)
    log.info("treino concluído", extra={"segundos": round(time.time() - t0), "registro": summary["registro"]})
    return summary


def log_to_mlflow(
    args: argparse.Namespace,
    fr: Frame,
    bundle: Bundle,
    params: dict[str, Any],
    rounds: int,
    summary: dict[str, Any],
    test_current: dict[str, Any],
    test_proposed: dict[str, Any],
    holdout: dict[str, Any] | None,
) -> dict[str, Any]:
    import mlflow
    from mlflow import MlflowClient

    mlflow.set_tracking_uri(args.tracking_uri)
    mlflow.set_experiment(args.experiment)
    client = MlflowClient()
    with mlflow.start_run(run_name=args.run_name or f"xgb-{time.strftime('%Y%m%d-%H%M%S')}") as run:
        run_id = run.info.run_id
        mlflow.log_params(
            {
                "dataset": os.path.basename(args.dataset),
                "dataset_sha256": bundle.meta["dataset_sha256"][:16],
                "linhas": len(fr),
                "fraudes": int(fr.y.sum()),
                "features": len(features.FEATURES),
                "optuna_trials": args.trials,
                "rounds": rounds,
                "holdout_scenario": args.holdout_scenario or "-",
                "seed": args.seed,
                **{f"xgb_{k}": v for k, v in params.items()},
            }
        )
        metrics = {**_flat_metrics("test", test_current), **_flat_metrics("test_faixas_propostas", test_proposed)}
        metrics["criterio_alertas_ok"] = float(summary["criterios"]["alertas_no_maximo_5pct"])
        metrics["criterio_recall_ok"] = float(summary["criterios"]["recall_no_bloqueio_85pct"])
        if holdout and holdout["recall_stop_sem_o_cenario_no_treino"] is not None:
            metrics["holdout_recall_stop"] = float(holdout["recall_stop_sem_o_cenario_no_treino"])
            if holdout["recall_stop_com_o_cenario_no_treino"] is not None:
                metrics["holdout_recall_stop_com_o_cenario"] = float(holdout["recall_stop_com_o_cenario_no_treino"])
        mlflow.log_metrics(metrics)
        imp = bundle.booster.get_score(importance_type="gain")
        with tempfile.TemporaryDirectory() as tmp:
            rep = Path(tmp) / "reports"
            rep.mkdir()
            (rep / "faixas-propostas.json").write_text(
                json.dumps(
                    {
                        "policy_version": "proposta",
                        "nota": "Gerada pelo treino. Revisar e copiar para services/fraud/bands.json.",
                        "segments": summary["faixas_propostas"],
                    },
                    indent=2,
                )
            )
            (rep / "teste-faixas-em-vigor.json").write_text(json.dumps(test_current, indent=2, default=float))
            (rep / "teste-faixas-propostas.json").write_text(json.dumps(test_proposed, indent=2, default=float))
            (rep / "holdout.json").write_text(json.dumps(holdout, indent=2, default=float))
            (rep / "importancia-features.json").write_text(
                json.dumps(dict(sorted(imp.items(), key=lambda kv: -kv[1])), indent=2)
            )
            mlflow.log_artifacts(str(rep), "reports")
            bundle.meta["run_id"] = run_id
            bundle.save(Path(tmp) / "bundle")
            mlflow.log_artifacts(str(Path(tmp) / "bundle"), "bundle")
        mlflow.set_tags({"tipo": "antifraude", "criterios_ok": str(all(summary["criterios"].values())).lower()})
        artifact_uri = run.info.artifact_uri

    try:
        client.get_registered_model(MODEL_NAME)
    except Exception:
        client.create_registered_model(MODEL_NAME, description="XGBoost calibrado do motor antifraude (fase 2)")
    mv = client.create_model_version(
        MODEL_NAME, source=f"{artifact_uri}/bundle", run_id=run_id, description=json.dumps(summary["criterios"])
    )
    alias = args.alias
    if alias == "auto":
        try:
            client.get_model_version_by_alias(MODEL_NAME, "champion")
            alias = "challenger"
        except Exception:
            alias = "champion"
    if alias != "none":
        client.set_registered_model_alias(MODEL_NAME, alias, mv.version)
    return {"run_id": run_id, "model": MODEL_NAME, "version": mv.version, "alias": alias}


def add_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--dataset", default=os.environ.get("ML_DATASET", "/data/dataset.jsonl.gz"))
    p.add_argument(
        "--bands",
        default=os.environ.get("FRAUD_BANDS_FILE", "services/fraud/bands.json"),
        help="faixas em vigor (as do gateway), avaliadas no teste",
    )
    p.add_argument("--trials", type=int, default=int(os.environ.get("ML_OPTUNA_TRIALS", "15")))
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--nthread", type=int, default=int(os.environ.get("ML_NTHREAD", "2")))
    p.add_argument("--holdout-scenario", default=os.environ.get("ML_HOLDOUT_SCENARIO", "pequenas-em-sequencia"))
    p.add_argument("--alias", default="auto", choices=["auto", "champion", "challenger", "none"])
    p.add_argument("--if-missing", action="store_true", help="só treina se ainda não houver champion")
    p.add_argument("--tracking-uri", default=os.environ.get("MLFLOW_TRACKING_URI", "http://mlflow:5000"))
    p.add_argument("--experiment", default="antifraude")
    p.add_argument("--run-name", default=None)
    p.add_argument("--no-mlflow", action="store_true", help="treina e salva localmente, sem MLflow")
    p.add_argument("--output", default=None)


def has_champion(tracking_uri: str) -> bool:
    from mlflow import MlflowClient

    try:
        MlflowClient(tracking_uri=tracking_uri).get_model_version_by_alias(MODEL_NAME, "champion")
        return True
    except Exception:
        return False
