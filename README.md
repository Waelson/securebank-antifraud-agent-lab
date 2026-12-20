# SecureBank Antifraude: laboratório de arquitetura

Laboratório para aprender arquitetura de antifraude de PIX Out: simulador → core de conta
corrente → motor antifraude com ML → auditoria central → análise de fraude com analista e
agente investigador (RAG). PIX, SPI/BACEN e MED são simulados e todos os dados são sintéticos.

Referências: documento de arquitetura e plano de implementação (oito fases). Este repositório
implementa uma fase por PR.

## Estado atual: fundação

A fundação sobe a plataforma com um comando e deixa as bibliotecas comuns prontas, para que
todo serviço já nasça autenticado, com segredos no Vault, auditado e com trace.

| Peça | O que tem |
|---|---|
| Infra (`deploy/compose`) | docker-compose com 6 redes e healthchecks: PostgreSQL (pgvector), Redis, Kafka (KRaft), Confluent Schema Registry, Keycloak, Vault (dev) + `vault-init`, OTel Collector, Jaeger v2, Prometheus, Grafana |
| Keycloak (`deploy/keycloak`) | realm `securebank` como código: 9 papéis, clients dos BFFs (PKCE), clients de serviço, audiências das APIs, claim `actor_type`, atributos `tenant` e `segmentos_permitidos`, usuários de teste com TOTP obrigatório |
| Vault (`deploy/vault/init`) | AppRole e política por serviço, usuários do PostgreSQL com senha só no Vault, chave da OpenAI só no Vault |
| Contratos (`contracts/events`) | envelope comum em JSON Schema, catálogo de tópicos, exemplos válidos e inválidos |
| Go (`services/pkg`) | JWT via JWKS, OTel (HTTP, Kafka, SQL), Kafka com envelope e traceparent, outbox, Vault AppRole, OPA embutido |
| Auditoria (`services/audit`) | consumidor Kafka, tabela só de inclusão com hash encadeado, `GET /audit/records`, `GET /audit/verify`, verificação periódica |
| Ferramentas (`services/tools`) | `contracts-init` (tópicos + schemas no Registry) e `smoke` (teste de fumaça) |
| Python (`python/securebank-common`) | OTel, Vault AppRole e envelope com a mesma validação do Go |
| CI (`.github/workflows`) | lint e testes Go e Python, contratos, `opa test`, e um job que roda `make up` + `make smoke` numa máquina limpa |

## Como rodar

Pré-requisitos: Docker Desktop com pelo menos 4 GB para a fundação (o compose completo das
próximas fases vai pedir de 8 a 10 GB), `make` e Go 1.27+ e `uv` só para rodar os testes fora
dos containers.

```sh
make env     # gera deploy/compose/.env com segredos aleatórios (fora do Git)
make up      # sobe tudo na ordem e espera ficar saudável
make smoke   # confere o critério de pronto da fundação
make stats   # memória por container
make down    # para (mantém os dados);  make clean apaga também os volumes
```

| URL | O quê |
|---|---|
| http://keycloak.localhost:8080/admin | Console do Keycloak (`KEYCLOAK_ADMIN_USER` / `KEYCLOAK_ADMIN_PASSWORD` do `.env`) |
| http://localhost:16686 | Jaeger |
| http://localhost:3000 | Grafana (`admin` / `GRAFANA_ADMIN_PASSWORD`), painel "SecureBank: plataforma" |
| http://localhost:8200 | Vault (token `VAULT_DEV_ROOT_TOKEN`) |
| http://localhost:8090 | API de auditoria (exige token com o papel `auditor`) |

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
services/audit/        serviço de auditoria
services/tools/        contracts-init e smoke
python/                pacotes Python (uv workspace)
policies/              políticas Rego (a partir da fase 3)
docs/adr/              decisões
```

## Como adicionar um serviço novo

1. Contrato primeiro: schema em `contracts/events/` e entrada em `topics.yaml`.
2. Uma linha em `deploy/vault/init/services.conf` (AppRole, e banco se precisar).
3. Client no `realm-securebank.json` se o serviço chamar outra API.
4. No compose, monte só o próprio AppRole (`volume.subpath: <serviço>`) e use as redes certas.
