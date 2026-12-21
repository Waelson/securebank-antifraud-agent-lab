# Imagem do processador do RAG (fase 4): extração, chunking e embeddings.
#   docker build -f python/rag.Dockerfile -t securebank/rag-processador .
# Só o pacote securebank-rag e as dependências dele (sem XGBoost nem MLflow).
FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 UV_LINK_MODE=copy UV_COMPILE_BYTECODE=1 \
    UV_PROJECT_ENVIRONMENT=/opt/venv PATH=/opt/venv/bin:$PATH
RUN pip install --no-cache-dir "uv==0.11.32"
WORKDIR /app
COPY pyproject.toml uv.lock ./
COPY python/securebank-common/pyproject.toml python/securebank-common/
COPY python/securebank-ml/pyproject.toml python/securebank-ml/
COPY python/securebank-rag/pyproject.toml python/securebank-rag/
COPY python/securebank-agent/pyproject.toml python/securebank-agent/
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --package securebank-rag --no-install-workspace
COPY python/securebank-common/ python/securebank-common/
COPY python/securebank-rag/ python/securebank-rag/
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --package securebank-rag --no-editable
# uid 65532, o mesmo do nonroot das imagens distroless (dono do AppRole no volume).
RUN useradd -u 65532 -m rag
USER rag
ENTRYPOINT ["securebank-rag"]
