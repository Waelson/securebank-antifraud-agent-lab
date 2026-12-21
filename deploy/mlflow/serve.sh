#!/bin/sh
# Sobe o servidor do MLflow num processo só.
#
# O "mlflow server" deixa o processo da CLI vivo ao lado do uvicorn (cada um com ~250 MB)
# e, desde a 3.x, ainda abre um executor de jobs com vários consumidores. No laboratório
# não usamos jobs, e a memória do Docker no Mac é curta: aqui o uvicorn roda direto, com
# as mesmas variáveis que a CLI passaria para ele (conferidas na versão do Dockerfile).
set -eu
DB="sqlite:////mlflow/mlflow.db"
export MLFLOW_SERVER_ENABLE_JOB_EXECUTION=false
export MLFLOW_ENABLE_WORKSPACES=false
export _MLFLOW_SERVER_FILE_STORE="$DB"
export _MLFLOW_SERVER_REGISTRY_STORE="$DB"
export _MLFLOW_SERVER_ARTIFACT_ROOT="mlflow-artifacts:/"
export _MLFLOW_SERVER_SERVE_ARTIFACTS=true
export _MLFLOW_SERVER_ARTIFACT_DESTINATION=/mlflow/artifacts
export _MLFLOW_SGI_NAME=uvicorn
# Só estes Host headers são aceitos (proteção contra DNS rebinding).
export MLFLOW_SERVER_ALLOWED_HOSTS="${MLFLOW_SERVER_ALLOWED_HOSTS:-mlflow:5000,localhost:5000,127.0.0.1:5000}"
mkdir -p /mlflow/artifacts
exec python -m uvicorn --host 0.0.0.0 --port 5000 --workers 1 --no-access-log mlflow.server.fastapi_app:app
