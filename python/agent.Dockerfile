# Imagem do agente assistido (fase 5): API do agente e avaliação.
#   docker build -f python/agent.Dockerfile -t securebank/agente .
# Só o pacote securebank-agent e as dependências dele (LangChain, MCP, Langfuse, OpenAI).
FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 UV_LINK_MODE=copy UV_COMPILE_BYTECODE=1 \
    UV_PROJECT_ENVIRONMENT=/opt/venv PATH=/opt/venv/bin:$PATH \
    SECUREBANK_CONTRACTS_DIR=/app/contracts/events
RUN pip install --no-cache-dir "uv==0.11.32"
WORKDIR /app
COPY pyproject.toml uv.lock ./
COPY python/securebank-common/pyproject.toml python/securebank-common/
COPY python/securebank-ml/pyproject.toml python/securebank-ml/
COPY python/securebank-rag/pyproject.toml python/securebank-rag/
COPY python/securebank-agent/pyproject.toml python/securebank-agent/
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --package securebank-agent --no-install-workspace
COPY contracts/events/ contracts/events/
COPY python/securebank-common/ python/securebank-common/
COPY python/securebank-agent/ python/securebank-agent/
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --package securebank-agent --no-editable
# Cenários do simulador: rótulo (fraud|legit) de cada caso na avaliação.
COPY services/simulator/scenarios/ /scenarios/
# uid 65532, o mesmo do nonroot das imagens distroless (dono do AppRole no volume).
RUN useradd -u 65532 -m agente
USER agente
ENTRYPOINT ["securebank-agent"]
