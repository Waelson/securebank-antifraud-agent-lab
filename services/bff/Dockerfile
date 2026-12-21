# BFF + UI estática. O contexto é a raiz do repositório.
#   docker build -f services/bff/Dockerfile --build-arg UI=simulador -t securebank/bff-simulador .
FROM node:22-alpine AS ui
WORKDIR /src
RUN corepack enable
COPY package.json pnpm-workspace.yaml pnpm-lock.yaml ./
ARG UI=simulador
COPY ui/${UI}/package.json ui/${UI}/
RUN --mount=type=cache,target=/root/.local/share/pnpm/store pnpm install --frozen-lockfile --filter "./ui/${UI}"
COPY ui/${UI}/ ui/${UI}/
RUN pnpm --filter "./ui/${UI}" build

FROM golang:1.27-alpine AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOFLAGS=-trimpath
COPY go.work go.work.sum* ./
COPY contracts/go.mod contracts/go.sum* contracts/
COPY services/pkg/go.mod services/pkg/go.sum services/pkg/
COPY services/audit/go.mod services/audit/go.sum services/audit/
COPY services/tools/go.mod services/tools/go.sum services/tools/
COPY services/core/go.mod services/core/go.sum services/core/
COPY services/fraud/go.mod services/fraud/go.sum services/fraud/
COPY services/spi/go.mod services/spi/go.sum services/spi/
COPY services/simulator/go.mod services/simulator/go.sum services/simulator/
COPY services/bff/go.mod services/bff/go.sum services/bff/
COPY services/cases/go.mod services/cases/go.sum services/cases/
COPY services/med/go.mod services/med/go.sum services/med/
COPY services/policy/go.mod services/policy/go.sum services/policy/
COPY services/rag/go.mod services/rag/go.sum services/rag/
COPY services/pseudo/go.mod services/pseudo/go.sum services/pseudo/
COPY services/mcp/go.mod services/mcp/go.sum services/mcp/
COPY services/egress/go.mod services/egress/go.sum services/egress/
RUN --mount=type=cache,target=/go/pkg/mod go mod download all
COPY contracts/ contracts/
COPY services/ services/
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go build -ldflags="-s -w" -o /out/app ./services/bff

FROM gcr.io/distroless/static-debian12:nonroot
ARG UI=simulador
COPY --from=build /out/app /app
COPY --from=ui /src/ui/${UI}/dist /ui
USER nonroot:nonroot
ENTRYPOINT ["/app"]
