# SecureBank Antifraude: atalhos do laboratório.
COMPOSE := docker compose -f deploy/compose/docker-compose.yml --env-file deploy/compose/.env

.DEFAULT_GOAL := help
.PHONY: help env up down clean ps logs smoke check-fase1 check-fase2 check-fase3 check-fase4 check-fase5 check-fase6 agent-eval rag-seed check-nao-avaliado seed stats test test-go test-py test-ui lint contracts ui vault-openai ml-train ml-promote ml-compare ml-labels ml-train-live ui-analise ui-conhecimento

help: ## lista os comandos
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  make %-13s %s\n", $$1, $$2}'

env: ## gera deploy/compose/.env com segredos aleatórios (fora do Git); num .env antigo, acrescenta os novos
	@./scripts/gen-env.sh

up: env ## sobe tudo na ordem definida e espera ficar saudável (a 1a vez treina o modelo: ~2 min)
	$(COMPOSE) up -d --build --wait --wait-timeout 600
	@echo
	@echo "Keycloak  http://keycloak.localhost:8080/admin  (usuário/senha no .env)"
	@echo "Jaeger    http://localhost:16686"
	@echo "Grafana   http://localhost:3000                 (admin / GRAFANA_ADMIN_PASSWORD)"
	@echo "Vault     http://localhost:8200                 (token VAULT_DEV_ROOT_TOKEN)"
	@echo "Auditoria http://localhost:8090/audit/records   (exige token com o papel auditor)"
	@echo "Simulador http://localhost:5174                 (fabio.operador / KC_TEST_USER_PASSWORD, com TOTP)"
	@echo "MLflow    http://127.0.0.1:5000                 (experimento antifraude, modelo antifraude-xgb)"
	@echo "Análise   http://localhost:5173                 (ana.n1, bruno.n2, carla.supervisora, diego.gestor; com TOTP)"
	@echo "Conhecim. http://localhost:5175                 (hugo.contribuidor, gabi.curadora, lia.curadora; otto.curador no tenant pld)"
	@echo "Langfuse  http://localhost:3001                 (admin@securebank.lab / LANGFUSE_ADMIN_PASSWORD)"
	@echo "Agente    autônomo DESLIGADO na subida: ligue pela tela Política da análise (quatro olhos)"
	@echo
	@echo "Próximo passo: make smoke (e make rag-seed para carregar o conteúdo inicial do RAG)"

down: ## para os containers (mantém os volumes)
	$(COMPOSE) --profile tools down

clean: ## para tudo e apaga os volumes (dados, Kafka, Keycloak)
	$(COMPOSE) --profile tools down --volumes --remove-orphans

ps: ## estado dos containers
	$(COMPOSE) ps -a

logs: ## segue os logs (ex.: make logs S=audit)
	$(COMPOSE) logs -f $(S)

smoke: ## teste de fumaça: fundação + fase 1 (idempotência, execução curta, core = auditoria)
	$(COMPOSE) --profile tools run --rm --build smoke

N ?= 10000
check-fase1: ## critério da fase 1: execução de N transações (padrão 10000) sem perder eventos
	$(COMPOSE) --profile tools run --rm --build smoke fase1 -n $(N)

check-fase2: ## critério da fase 2: champion no MLflow, decisões do modelo e p99 < 150 ms (N transações)
	$(COMPOSE) --profile tools run --rm --build smoke fase2 -n $(N)

check-fase3: ## critério da fase 3: casos abertos, MED pelo N2, negação do N1, auditoria e data.config com quatro olhos
	$(COMPOSE) --profile tools run --rm --build smoke fase3

check-fase4: ## critério da fase 4: só aprovado aparece, vigência, injection sinalizada, RLS entre tenants, relevância mínima
	$(COMPOSE) --profile tools run --rm --build smoke fase4

check-fase5: ## critério da fase 5: dossiê por token exchange, citações válidas, isolamento do caso, Langfuse sem PII, mesmo trace_id
	$(COMPOSE) --profile tools run --rm --build smoke fase5

check-fase6: ## critério da fase 6: worker por case.opened, MED automático nos limites, limite diário, kill switches e rede isolada
	$(COMPOSE) exec -T agente securebank-agent netcheck
	$(COMPOSE) --profile tools run --rm --build smoke fase6

agent-eval: ## avaliação do agente: ~40 casos reais por cenário + chat + red team, com o experimento no Langfuse
	$(COMPOSE) --profile tools run --rm --build agent-eval

rag-seed: ## envia o conteúdo inicial (knowledge/) pela pipeline do curador: lab.contribuidor envia, lab.curador1/2 aprovam
	$(COMPOSE) --profile tools run --rm --build smoke rag-seed

SEED ?= 7
ml-train: ## treina um modelo novo (SEED=7 do Optuna/XGBoost) e registra como challenger: roda em shadow, não decide
	$(COMPOSE) run --rm --build ml-train --alias challenger --seed $(SEED)

ml-promote: ## promove o challenger a champion (a inferência troca o modelo em até 30 s)
	$(COMPOSE) run --rm --entrypoint securebank-ml ml-train promote

ml-compare: ## compara champion x challenger numa execução do simulador (ex.: make ml-compare RUN=<run_id>)
	@test -n "$(RUN)" || { echo "use: make ml-compare RUN=<simulation_run_id>"; exit 1; }
	$(COMPOSE) --profile tools run --rm ml-compare compare --simulation-run-id $(RUN)

ml-labels: ## rotulagem: case.decided (analista) + cenário do simulador -> /data/dataset-live.jsonl.gz
	$(COMPOSE) --profile tools run --rm ml-compare labels

ml-train-live: ## treina um challenger com o dataset rotulado ao vivo (make ml-labels antes)
	$(COMPOSE) run --rm -e ML_DATASET=/data/dataset-live.jsonl.gz ml-train --alias challenger --seed $(SEED)

check-nao-avaliado: ## para o antifraude, confere que o core aprova como NOT_EVALUATED e religa
	$(COMPOSE) stop antifraude
	$(COMPOSE) --profile tools run --rm --build smoke nao-avaliado; st=$$?; \
	$(COMPOSE) start antifraude; exit $$st

seed: ## roda de novo os jobs de preparação (Vault, realm, migrações, tópicos e schemas)
	$(COMPOSE) up -d --force-recreate vault-init keycloak-sync contracts-init audit-migrate core-migrate simulator-migrate politicas-migrate casos-migrate med-migrate rag-migrate ml-train

stats: ## consumo de memória e CPU por container
	@docker stats --no-stream --format 'table {{.Name}}\t{{.MemUsage}}\t{{.CPUPerc}}'

vault-openai: ## grava a chave da OpenAI no Vault sem deixá-la no disco
	@./scripts/vault-openai.sh

GO_PKGS := ./contracts/... ./services/pkg/... ./services/audit/... ./services/tools/... \
	./services/core/... ./services/fraud/... ./services/spi/... ./services/simulator/... ./services/bff/... \
	./services/cases/... ./services/med/... ./services/policy/... ./services/rag/... \
	./services/pseudo/... ./services/mcp/... ./services/egress/...

test: test-go test-py test-ui ## todos os testes

test-go: ## testes Go (contratos, bibliotecas e serviços)
	go test $(GO_PKGS)

test-py: ## testes Python
	uv run pytest -q

lint: ## lint Go e Python
	go vet $(GO_PKGS)
	uv run ruff check python
	pnpm -r lint

test-ui: ## checagem de tipos e build das UIs (React/TypeScript)
	pnpm install --frozen-lockfile
	pnpm -r build

ui: ## roda a UI do simulador em modo dev (Vite em :5180, API pelo BFF em :5174)
	pnpm --filter ./ui/simulador dev

ui-analise: ## roda a UI da análise em modo dev (Vite em :5181, API pelo BFF em :5173)
	pnpm --filter ./ui/analise dev

ui-conhecimento: ## roda a UI de conhecimento em modo dev (Vite em :5182, API pelo BFF em :5175)
	pnpm --filter ./ui/conhecimento dev

contracts: ## valida os JSON Schemas e os exemplos, e roda os testes das políticas (opa)
	go test ./contracts/...
	@command -v opa >/dev/null && opa test policies || echo "opa não instalado: pulei opa test policies"
