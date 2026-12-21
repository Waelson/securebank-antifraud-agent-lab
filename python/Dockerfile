# Imagem dos componentes Python de ML (fase 2): treino, inferência e feature store.
#   docker build -f python/Dockerfile -t securebank/ml .
# O contexto é a raiz do repositório: a imagem leva os contratos (schemas dos eventos), as
# faixas em vigor e o binário do simulador, que gera o dataset de treino.

# 1. O gerador do dataset é o mesmo código Go do simulador.
FROM golang:1.27-alpine AS simulator
WORKDIR /src
ENV CGO_ENABLED=0 GOFLAGS=-trimpath
COPY go.work go.work.sum* ./
COPY contracts/ contracts/
COPY services/ services/
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go build -ldflags="-s -w" -o /out/simulator ./services/simulator

# 2. Python com as dependências travadas no uv.lock.
FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 UV_LINK_MODE=copy UV_COMPILE_BYTECODE=1 \
    UV_PROJECT_ENVIRONMENT=/opt/venv PATH=/opt/venv/bin:$PATH \
    SECUREBANK_CONTRACTS_DIR=/app/contracts/events \
    MLFLOW_DISABLE_TELEMETRY=true DO_NOT_TRACK=true MLFLOW_DISABLE_AGENT_HINT=1 GIT_PYTHON_REFRESH=quiet
RUN pip install --no-cache-dir "uv==0.11.32"
WORKDIR /app
COPY pyproject.toml uv.lock ./
COPY python/securebank-common/pyproject.toml python/securebank-common/
COPY python/securebank-ml/pyproject.toml python/securebank-ml/
COPY python/securebank-rag/pyproject.toml python/securebank-rag/
COPY python/securebank-agent/pyproject.toml python/securebank-agent/
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --package securebank-ml --no-install-workspace
COPY python/securebank-common/ python/securebank-common/
COPY python/securebank-ml/ python/securebank-ml/
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --package securebank-ml --no-editable
COPY contracts/events/ contracts/events/
COPY services/fraud/bands.json services/fraud/bands.json
COPY services/simulator/scenarios/ services/simulator/scenarios/
COPY --from=simulator /out/simulator /usr/local/bin/simulator
COPY python/ml-bootstrap.sh /usr/local/bin/ml-bootstrap
# uid 65532, o mesmo do nonroot das imagens distroless: o vault-init entrega o AppRole
# (/vault/approle) legível só para esse usuário.
RUN useradd -u 65532 -m ml && mkdir -p /data && chown ml /data
USER ml
ENTRYPOINT ["securebank-ml"]
