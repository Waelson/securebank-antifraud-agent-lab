#!/bin/sh
# Job ml-train do compose: gera o dataset (se ainda não existe no volume) e treina.
#   ml-bootstrap            primeira subida: só treina se não houver champion no MLflow
#   ml-bootstrap --alias challenger   novo modelo em shadow (make ml-train)
set -eu
DATASET="${ML_DATASET:-/data/dataset-v1.jsonl.gz}"
if [ ! -f "$DATASET" ]; then
  echo "gerando o dataset de treino em $DATASET (90 dias simulados)"
  simulator dataset -out "$DATASET" -days "${ML_DAYS:-90}" -customers "${ML_CUSTOMERS:-1500}" -seed "${ML_SEED:-42}"
fi
exec securebank-ml train --dataset "$DATASET" --bands /app/services/fraud/bands.json "$@"
