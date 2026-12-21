# MLflow Tracking Server + Model Registry do laboratório (fase 2).
# Versão fixa: o entrypoint sobe o uvicorn direto (ver serve.sh) e depende de como esta
# versão do MLflow lê a configuração.
FROM python:3.13-slim
ARG MLFLOW_VERSION=3.18.2
RUN pip install --no-cache-dir "mlflow==${MLFLOW_VERSION}" \
 && useradd -u 10001 -m mlflow && mkdir -p /mlflow && chown mlflow /mlflow
COPY serve.sh /usr/local/bin/mlflow-serve
USER mlflow
WORKDIR /mlflow
EXPOSE 5000
ENTRYPOINT ["/bin/sh", "/usr/local/bin/mlflow-serve"]
