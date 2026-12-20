# SecureBank Antifraude: laboratório de arquitetura

Laboratório para aprender arquitetura de antifraude de PIX Out: simulador → core de conta
corrente → motor antifraude com ML → auditoria central → análise de fraude com analista e
agente investigador (RAG). PIX, SPI/BACEN e MED são simulados e todos os dados são sintéticos.

Referências: documento de arquitetura e plano de implementação (oito fases). Este repositório
implementa uma fase por PR.

## Estado atual: fase 1 (core e simulador)

A fundação sobe a plataforma (Keycloak, Vault, Kafka, auditoria, OTel). A fase 1 põe o
primeiro fluxo de negócio em cima dela: simulador → core de conta corrente → antifraude
provisório (regras + score) → SPI simulado, com todo evento auditado e com trace.

| Peça | O que tem |
|---|---|
| Contratos (`contracts/`) | OpenAPI 3.1 do core, do antifraude, do SPI e do simulador; schemas `pix.transfer.requested`, `fraud.evaluated`, `pix.transfer.decided`, `simulation.run_started/finished` |
| Core (`services/core`) | contas, chaves PIX, DICT simulado, razão de partidas dobradas (só inclusão), `POST /pix/transfers` com `Idempotency-Key`, reserva de saldo e limite diário, antifraude com timeout de 150 ms (sem resposta = `NOT_EVALUATED`, sempre aprova), step-up com expiração, outbox com traceparent, liquidação e devolução no SPI |
| Antifraude provisório (`services/fraud`) | regras duras (chave marcada, lista de bloqueio) + score de regras com motivos, faixas por segmento (`faixas-v1`), contrato final (o modelo de ML entra na fase 2) |
| SPI simulado (`services/spi`) | liquidação idempotente com E2E id, devolução (MED ou operacional) |
| Simulador (`services/simulator`) | contas sintéticas por segmento (laranjas, vítimas, recebedores), cenários em YAML (conta laranja, falsa central, account takeover, pequenas em sequência, recebedor novo de madrugada e ruídos), relógio simulado, seed, `simulation_run_id`, log ao vivo (SSE), descarte da execução, placar esperado × decidido com p50/p99 |
| BFF + UI (`services/bff`, `ui/simulador`) | OIDC com PKCE, sessão em cookie httpOnly, token só no servidor; UI React/TypeScript com execução, cenários, contas, log ao vivo com link para o Jaeger e placar |
| Fundação | PostgreSQL, Redis, Kafka, Schema Registry, Keycloak (realm como código + `keycloak-sync`), Vault + AppRole por serviço, auditoria com hash encadeado, OTel Collector, Jaeger, Prometheus, Grafana |

## Como rodar

Pré-requisitos: Docker Desktop com pelo menos 4 GB (a fase 1 soma uns 200 MB à fundação;
o Jaeger guarda no máximo 4 mil traces em memória), `make`, e Go 1.27+, `uv` e `pnpm` só para
rodar os testes fora dos containers.

```sh
make env     # gera deploy/compose/.env com segredos aleatórios (fora do Git)
make up      # sobe tudo na ordem e espera ficar saudável
make smoke   # fundação + fase 1 (idempotência e uma execução curta do simulador)
make check-fase1          # execução de 10 mil transações: total do core = total da auditoria
make check-nao-avaliado   # para o antifraude e confere que o core aprova como NOT_EVALUATED
make stats   # memória por container
make down    # para (mantém os dados);  make clean apaga também os volumes
```

| URL | O quê |
|---|---|
| http://localhost:5174 | UI do simulador (`fabio.operador`, papel `operador_simulacao`) |
| http://keycloak.localhost:8080/admin | Console do Keycloak (`KEYCLOAK_ADMIN_USER` / `KEYCLOAK_ADMIN_PASSWORD` do `.env`) |
| http://localhost:16686 | Jaeger |
| http://localhost:3000 | Grafana (`admin` / `GRAFANA_ADMIN_PASSWORD`), painel "SecureBank: plataforma" |
| http://localhost:8200 | Vault (token `VAULT_DEV_ROOT_TOKEN`) |
| http://localhost:8090 | API de auditoria (exige token com o papel `auditor`) |
| http://localhost:8091 | API do core, para inspeção (exige token com audiência `api-core`) |

Todas as portas são publicadas só em 127.0.0.1: nada do laboratório fica acessível pela rede
local.

O `--import-realm` do Keycloak só importa o realm na primeira subida. Por isso o job
`keycloak-sync` reaplica o `realm-securebank.json` a cada `make up`: clients e service accounts
voltam a ser os do arquivo, papéis que faltam são criados, e usuários humanos (senha, TOTP)
não mudam.

O endereço do Keycloak é `keycloak.localhost` para o navegador e para os containers, para o
`iss` do token ser o mesmo nos dois lados. Navegadores e o `curl` já resolvem `*.localhost`
para 127.0.0.1.

### Chave da OpenAI

Só é usada a partir da fase 5. Ela fica no Vault, nunca no código: `make vault-openai` pede a
chave sem eco e grava em `secret/agent-worker/openai`. Como o Vault do laboratório roda em
modo dev (em memória), a alternativa é deixar `OPENAI_API_KEY` no `.env`, que o `vault-init`
grava a cada subida.

### Usuários de teste

`ana.n1`, `bruno.n2`, `carla.supervisora`, `diego.gestor`, `elisa.auditora`, `fabio.operador`,
`gabi.curadora`, `hugo.contribuidor`, `iris.admin`, todos com a senha `KC_TEST_USER_PASSWORD`
do `.env`. No primeiro login cada um configura o TOTP (MFA obrigatório).

## Critério de pronto da fase 1

| Critério | Como conferir |
|---|---|
| Execução de 10 mil transações sem perder eventos (total do core = total da auditoria) | `make check-fase1` (no CI roda com 2 mil) |
| Com o antifraude fora do ar, as transferências saem `NOT_EVALUATED` e aprovadas | `make check-nao-avaliado` |
| A mesma `Idempotency-Key` não duplica lançamentos | `make smoke` |
| O placar mostra esperado × decidido por cenário e latência p50/p99 | aba Placar da UI; `make smoke` imprime o resumo |

## Critério de pronto da fundação

| Critério | Como conferir |
|---|---|
| `make up` sobe tudo saudável, na ordem definida, numa máquina limpa | `make clean && make up`; job `e2e` do CI |
| Um evento de teste publicado no Kafka aparece na auditoria com hash, e `GET /audit/verify` confirma a cadeia | `make smoke` |
| O mesmo evento aparece como trace no Jaeger | `make smoke` imprime o link do trace |
| Um serviço lê a senha do banco no Vault e rejeita chamada sem token válido do Keycloak | a auditoria faz as duas coisas; `make smoke` confere 401 sem token e com token inválido |

## Estrutura

```
contracts/events/      envelope + schemas + topics.yaml (+ exemplos)
deploy/compose/        docker-compose.yml, .env.example
deploy/keycloak/       realm-securebank.json
deploy/vault/init/     job vault-init (services.conf define os AppRoles)
deploy/otel/           collector.yaml (lista permitida de atributos, LGPD)
deploy/grafana/        datasources e painéis
services/pkg/          bibliotecas Go comuns
contracts/openapi/     OpenAPI 3.1 das APIs
deploy/jaeger/         config do Jaeger (memória limitada)
services/audit/        serviço de auditoria
services/core/         core de conta corrente
services/fraud/        antifraude provisório (regras + score)
services/spi/          SPI simulado
services/simulator/    simulador (cenários em scenarios/*.yaml)
services/bff/          BFF genérico (OIDC + PKCE) que serve a UI
services/tools/        contracts-init, realm-sync e smoke
ui/simulador/          UI React/TypeScript do simulador
python/                pacotes Python (uv workspace)
policies/              políticas Rego (a partir da fase 3)
docs/adr/              decisões
```

## Como adicionar um serviço novo

1. Contrato primeiro: schema em `contracts/events/` e entrada em `topics.yaml`.
2. Uma linha em `deploy/vault/init/services.conf` (AppRole, e banco se precisar).
3. Client no `realm-securebank.json` se o serviço chamar outra API.
4. No compose, monte só o próprio AppRole (`volume.subpath: <serviço>`) e use as redes certas.
