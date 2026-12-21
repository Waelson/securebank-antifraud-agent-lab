# SecureBank Antifraude: laboratório de arquitetura

Laboratório para aprender arquitetura de antifraude de PIX Out: simulador → core de conta
corrente → motor antifraude com ML → auditoria central → análise de fraude com analista e
agente investigador (RAG). PIX, SPI/BACEN e MED são simulados e todos os dados são sintéticos.

Referências: documento de arquitetura e plano de implementação (oito fases). Este repositório
implementa uma fase por PR.

## Estado atual: fase 2 (motor antifraude com ML)

A fundação sobe a plataforma (Keycloak, Vault, Kafka, auditoria, OTel). A fase 1 pôs o
primeiro fluxo de negócio em cima dela (simulador → core → antifraude → SPI). A fase 2 troca
o antifraude provisório por um modelo XGBoost servido a partir do MLflow, com features em
Redis e faixas de decisão por segmento.

```
core ──POST /fraud/evaluate──▶ antifraude (Go, gateway) ──MGET──▶ Redis (feature store)
                                   │  regras duras primeiro (chave marcada, lista de bloqueio)
                                   └──POST /score──▶ ml-inferencia (Python) ◀── MLflow (champion/challenger)
Kafka pix.transfer.requested ──▶ ml-featurestore (Python) ──▶ Redis
```

| Peça | O que tem |
|---|---|
| Dataset (`simulator dataset`) | 90 dias simulados, 1.500 clientes, 2% de fraude, com o corpo exato do `/fraud/evaluate` mais rótulo e cenário; recebedores legítimos com chave nova, laranjas com chave antiga e rotação de laranjas, para o modelo não aprender um atalho |
| Features (`python/securebank-ml`) | 23 features ponto no tempo (velocidade 1 h/24 h, valor × média do cliente e do segmento, recebedor novo, idade da chave, aparelho novo, distância, horário...). O mesmo código calcula offline (replay) e online (estado no Redis); um teste compara os dois |
| Feature store (`ml-featurestore`) | consome `pix.transfer.requested`, grava o estado por cliente e por chave (hash da chave, LGPD) no Redis, idempotente por `transfer_id` |
| Treino (`ml-train`) | divisão temporal, Optuna, `scale_pos_weight`, calibração isotônica num trecho separado, faixas propostas, relatório por cenário e por segmento, PSI de referência, e um segundo modelo sem o cenário `pequenas-em-sequencia` para medir o que nunca foi visto. Tudo no MLflow |
| Inferência (`ml-inferencia`) | FastAPI com token do Keycloak (só o client `antifraude`), champion decide, challenger roda em shadow e nunca decide, troca de modelo pelo alias do registry em até 30 s, motivos por TreeSHAP só acima do corte `flag` do segmento |
| Gateway (`services/fraud`) | regras duras → Redis → modelo → faixas `faixas-v2`; Redis ou modelo fora do ar = 503, e o core aprova como `NOT_EVALUATED` (sem fallback silencioso para regras) |
| Observabilidade | painel Grafana "SecureBank: modelo antifraude" com PSI, concordância do shadow, decisões por faixa, distribuição do score, latência e atraso do feature store |

## Como rodar

Pré-requisitos: Docker Desktop com pelo menos 4 GB. Tudo no ar ocupa perto de 2,9 GB: a
fase 2 soma uns 410 MB (MLflow ~220 MB, inferência ~120 MB, feature store ~70 MB), e o job de
treino usa uns 400 MB enquanto roda e sai. O Jaeger guarda no máximo 4 mil traces em memória.
`make`, e Go 1.27+, `uv` e `pnpm` só para rodar os testes fora dos containers.

```sh
make env     # gera deploy/compose/.env com segredos aleatórios (fora do Git)
make up      # sobe tudo na ordem e espera ficar saudável (a 1ª vez treina o modelo: ~2 min)
make smoke   # fundação + fase 1 + fase 2 (execuções curtas do simulador)
make check-fase1          # execução de 10 mil transações: total do core = total da auditoria
make check-fase2 N=2000   # champion no MLflow, decisões do modelo, p99 < 150 ms
make ml-train             # treina um modelo novo como challenger (shadow), SEED=7 por padrão
make ml-compare RUN=<id>  # champion × challenger numa execução do simulador (vai pro MLflow)
make ml-promote           # challenger vira champion; o antigo fica com o alias "previous"
make check-nao-avaliado   # para o antifraude e confere que o core aprova como NOT_EVALUATED
make stats   # memória por container
make down    # para (mantém os dados);  make clean apaga também os volumes
```

| URL | O quê |
|---|---|
| http://localhost:5174 | UI do simulador (`fabio.operador`, papel `operador_simulacao`) |
| http://keycloak.localhost:8080/admin | Console do Keycloak (`KEYCLOAK_ADMIN_USER` / `KEYCLOAK_ADMIN_PASSWORD` do `.env`) |
| http://localhost:16686 | Jaeger |
| http://localhost:3000 | Grafana (`admin` / `GRAFANA_ADMIN_PASSWORD`), painéis "SecureBank: plataforma" e "SecureBank: modelo antifraude" |
| http://localhost:5000 | MLflow (experimentos, métricas do teste, relatórios e o registry `antifraude-xgb`) |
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

### O modelo

O primeiro `make up` gera o dataset (uns 5 s) e treina o champion (uns 80 s com 2 threads e
15 tentativas do Optuna) no volume `ml-data`. Nas próximas subidas o `ml-train` vê que já há
champion e sai na hora. `make env` acrescenta ao `.env` as chaves novas que faltarem
(`KC_SECRET_ANTIFRAUDE`), sem mexer nas existentes.

O feature store começa vazio, e um cliente sem histórico parece "recebedor novo, aparelho
novo" em toda transação: os primeiros PIX de cada cliente saem com mais alertas. É o cold
start de qualquer feature store. O `make check-fase2` passa 3 mil transações legítimas antes
de medir (`SMOKE_WARMUP=0` desliga). O relógio simulado continua de uma execução para a outra
(nunca volta), senão o histórico de uma execução anterior ficaria "no futuro" e não contaria.

O critério "recall de pelo menos 85% no bloqueio" foi lido como: a fraude é parada se sai
`BLOCKED`, ou se sai `STEP_UP` e o cliente não confirma (no cenário de falsa central a vítima
confirma, então step-up não segura). Só `BLOCKED` aparece à parte nos relatórios.

### Chave da OpenAI

Só é usada a partir da fase 5. Ela fica no Vault, nunca no código: `make vault-openai` pede a
chave sem eco e grava em `secret/agent-worker/openai`. Como o Vault do laboratório roda em
modo dev (em memória), a alternativa é deixar `OPENAI_API_KEY` no `.env`, que o `vault-init`
grava a cada subida.

### Usuários de teste

`ana.n1`, `bruno.n2`, `carla.supervisora`, `diego.gestor`, `elisa.auditora`, `fabio.operador`,
`gabi.curadora`, `hugo.contribuidor`, `iris.admin`, todos com a senha `KC_TEST_USER_PASSWORD`
do `.env`. No primeiro login cada um configura o TOTP (MFA obrigatório).

## Critério de pronto da fase 2

| Critério | Resultado no teste (últimos 15 dias do dataset) | Como conferir |
|---|---|---|
| p99 do `fraud/evaluate` abaixo de 150 ms no TPS alvo do simulador | 72 ms a 120 TPS (p50 7 ms), visto pelo core | `make check-fase2` |
| Cortes calibrados: no máximo 5% de marcadas e recall de pelo menos 85% no bloqueio | 3,0% de alertas, 93% de recall (85% só com `BLOCKED`) | `make check-fase2`; MLflow, métricas `test_*` |
| AUC-PR, recall e valor salvo no MLflow para o modelo v1 | AUC-PR 0,97, valor salvo R$ 1,8 mi, perdido R$ 70 mil | MLflow, experimento `antifraude` |
| Modelo novo roda em shadow sem afetar decisões | challenger devolve `shadow_score` em `fraud.evaluated` e métrica de concordância | `make ml-train`, depois `make ml-compare RUN=<id>` |
| Cenário fora do treino medido e registrado | `pequenas-em-sequencia`: 12% de recall sem o cenário no treino (49% com outro seed), 97% com ele | MLflow, `holdout_recall_stop` e `holdout_recall_stop_com_o_cenario` |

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
services/fraud/        antifraude: gateway (regras duras + feature store + modelo + faixas)
services/spi/          SPI simulado
services/simulator/    simulador (cenários em scenarios/*.yaml)
services/bff/          BFF genérico (OIDC + PKCE) que serve a UI
services/tools/        contracts-init, realm-sync e smoke
ui/simulador/          UI React/TypeScript do simulador
python/                pacotes Python (uv workspace); securebank-ml = features, treino, inferência
deploy/mlflow/         imagem do MLflow (servidor num processo só)
policies/              políticas Rego (a partir da fase 3)
docs/adr/              decisões
```

## Como adicionar um serviço novo

1. Contrato primeiro: schema em `contracts/events/` e entrada em `topics.yaml`.
2. Uma linha em `deploy/vault/init/services.conf` (AppRole, e banco se precisar).
3. Client no `realm-securebank.json` se o serviço chamar outra API.
4. No compose, monte só o próprio AppRole (`volume.subpath: <serviço>`) e use as redes certas.
