"""securebank-ml: train | serve | featurestore | compare | promote | labels."""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import time
from typing import Any

_STD = set(vars(logging.LogRecord("", 0, "", 0, "", None, None))) | {"message", "asctime", "taskName"}


class JSONFormatter(logging.Formatter):
    """Log em JSON, como os serviços Go (campos extras viram chaves)."""

    def format(self, record: logging.LogRecord) -> str:
        d: dict[str, Any] = {
            "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(record.created)),
            "level": record.levelname,
            "msg": record.getMessage(),
            "logger": record.name,
        }
        d.update({k: v for k, v in vars(record).items() if k not in _STD})
        return json.dumps(d, ensure_ascii=False, default=str)


def _logging() -> None:
    h = logging.StreamHandler(sys.stdout)
    h.setFormatter(JSONFormatter())
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"), handlers=[h], force=True)


def promote(args: argparse.Namespace) -> None:
    """challenger -> champion; o champion anterior fica com o alias "previous"."""
    from mlflow import MlflowClient

    from .model import MODEL_NAME

    c = MlflowClient(tracking_uri=args.tracking_uri)
    chall = c.get_model_version_by_alias(MODEL_NAME, "challenger")
    try:
        old = c.get_model_version_by_alias(MODEL_NAME, "champion")
        c.set_registered_model_alias(MODEL_NAME, "previous", old.version)
    except Exception:
        old = None
    c.set_registered_model_alias(MODEL_NAME, "champion", chall.version)
    c.delete_registered_model_alias(MODEL_NAME, "challenger")
    logging.getLogger("securebank_ml").info(
        "promovido", extra={"champion": chall.version, "anterior": old.version if old else None}
    )


def main(argv: list[str] | None = None) -> None:
    _logging()
    p = argparse.ArgumentParser(prog="securebank-ml")
    sub = p.add_subparsers(dest="cmd", required=True)

    from . import compare, labels, train

    t = sub.add_parser("train", help="treina, avalia e registra no MLflow")
    train.add_args(t)
    sub.add_parser("serve", help="API de inferência (FastAPI)")
    sub.add_parser("featurestore", help="consumidor Kafka -> Redis")
    c = sub.add_parser("compare", help="champion x challenger numa execução do simulador")
    compare.add_args(c)
    lb = sub.add_parser("labels", help="rotulagem: case.decided + cenário -> dataset de treino")
    labels.add_args(lb)
    pr = sub.add_parser("promote", help="challenger vira champion")
    pr.add_argument("--tracking-uri", default=os.environ.get("MLFLOW_TRACKING_URI", "http://mlflow:5000"))

    args = p.parse_args(argv)
    if args.cmd == "train":
        if args.if_missing and not args.no_mlflow and train.has_champion(args.tracking_uri):
            logging.getLogger("securebank_ml").info("já existe champion no MLflow; treino pulado (--if-missing)")
            return
        summary = train.run(args)
        print(
            json.dumps(
                {k: summary[k] for k in ("criterios", "faixas_propostas", "holdout", "registro") if k in summary},
                indent=2,
                ensure_ascii=False,
                default=float,
            )
        )
    elif args.cmd == "serve":
        from .inference import main as serve

        serve()
    elif args.cmd == "featurestore":
        from .featurestore import run

        run()
    elif args.cmd == "compare":
        compare.run(args)
    elif args.cmd == "labels":
        labels.run(args)
    elif args.cmd == "promote":
        promote(args)


if __name__ == "__main__":
    main()
