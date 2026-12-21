# SecureBank Antifraude: atalhos do laboratório.
COMPOSE := docker compose -f deploy/compose/docker-compose.yml --env-file deploy/compose/.env

.DEFAULT_GOAL := help
.PHONY: help env up down clean ps logs smoke check-fase1 check-fase2 check-nao-avaliado seed stats test test-go test-py test-ui lint contracts ui vault-openai ml-train ml-promote ml-compare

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
	@echo "MLflow    http://localhost:5000                 (experimento antifraude, modelo antifraude-xgb)"
	@echo
	@echo "Próximo passo: make smoke"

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

SEED ?= 7
ml-train: ## treina um modelo novo (SEED=7 do Optuna/XGBoost) e registra como challenger: roda em shadow, não decide
	$(COMPOSE) run --rm --build ml-train --alias challenger --seed $(SEED)

ml-promote: ## promove o challenger a champion (a inferência troca o modelo em até 30 s)
	$(COMPOSE) run --rm --entrypoint securebank-ml ml-train promote

ml-compare: ## compara champion x challenger numa execução do simulador (ex.: make ml-compare RUN=<run_id>)
	@test -n "$(RUN)" || { echo "use: make ml-compare RUN=<simulation_run_id>"; exit 1; }
	$(COMPOSE) --profile tools run --rm ml-compare compare --simulation-run-id $(RUN)

check-nao-avaliado: ## para o antifraude, confere que o core aprova como NOT_EVALUATED e religa
	$(COMPOSE) stop antifraude
	$(COMPOSE) --profile tools run --rm --build smoke nao-avaliado; st=$$?; \
	$(COMPOSE) start antifraude; exit $$st

seed: ## roda de novo os jobs de preparação (Vault, realm, migrações, tópicos e schemas)
	$(COMPOSE) up -d --force-recreate vault-init keycloak-sync contracts-init audit-migrate core-migrate simulator-migrate ml-train

stats: ## consumo de memória e CPU por container
	@docker stats --no-stream --format 'table {{.Name}}\t{{.MemUsage}}\t{{.CPUPerc}}'

vault-openai: ## grava a chave da OpenAI no Vault sem deixá-la no disco
	@./scripts/vault-openai.sh

GO_PKGS := ./contracts/... ./services/pkg/... ./services/audit/... ./services/tools/... \
	./services/core/... ./services/fraud/... ./services/spi/... ./services/simulator/... ./services/bff/...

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

contracts: ## valida os JSON Schemas e os exemplos
	go test ./contracts/...
