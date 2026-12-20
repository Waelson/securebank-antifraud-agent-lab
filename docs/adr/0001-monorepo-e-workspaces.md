# ADR 0001: monorepo com um workspace por linguagem

**Status:** aceita (fundação)

Um único repositório com `go.work` para os módulos Go, `uv` para o Python e `pnpm` para as UIs
(a partir da fase 1). Contratos, políticas e deploy ficam fora do código dos serviços.

- Cada módulo Go tem `replace` para os vizinhos, além do `go.work`, para que `go mod tidy`
  funcione dentro de cada módulo.
- `contracts` é um módulo Go que embute os JSON Schemas (`go:embed`). Produtor e consumidor
  validam contra exatamente a mesma versão registrada no Schema Registry.
- Uma imagem Go única (`services/Dockerfile`, `ARG PKG`) gera todos os binários, com
  contexto na raiz do repositório.
