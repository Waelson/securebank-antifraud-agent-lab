# SecureBank Antifraude: atalhos do laboratório.
COMPOSE := docker compose -f deploy/compose/docker-compose.yml --env-file deploy/compose/.env

.DEFAULT_GOAL := help
.PHONY: help env up down clean ps logs smoke seed stats test test-go test-py lint contracts vault-openai

help: ## lista os comandos
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  make %-13s %s\n", $$1, $$2}'

deploy/compose/.env:
	@./scripts/gen-env.sh

env: deploy/compose/.env ## gera deploy/compose/.env com segredos aleatórios (fora do Git)

up: deploy/compose/.env ## sobe tudo na ordem definida e espera ficar saudável
	$(COMPOSE) up -d --build --wait --wait-timeout 300
	@echo
	@echo "Keycloak  http://keycloak.localhost:8080/admin  (usuário/senha no .env)"
	@echo "Jaeger    http://localhost:16686"
	@echo "Grafana   http://localhost:3000                 (admin / GRAFANA_ADMIN_PASSWORD)"
	@echo "Vault     http://localhost:8200                 (token VAULT_DEV_ROOT_TOKEN)"
	@echo "Auditoria http://localhost:8090/audit/records   (exige token com o papel auditor)"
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

smoke: ## teste de fumaça: Kafka -> auditoria com hash -> verify -> Jaeger, e 401 sem token
	$(COMPOSE) --profile tools run --rm --build smoke

seed: ## roda de novo os jobs de preparação (Vault, migrações, tópicos e schemas)
	$(COMPOSE) up -d --force-recreate vault-init contracts-init audit-migrate

stats: ## consumo de memória e CPU por container
	@docker stats --no-stream --format 'table {{.Name}}\t{{.MemUsage}}\t{{.CPUPerc}}'

vault-openai: ## grava a chave da OpenAI no Vault sem deixá-la no disco
	@./scripts/vault-openai.sh

test: test-go test-py ## todos os testes

test-go: ## testes Go (contratos, bibliotecas e serviços)
	go test ./contracts/... ./services/pkg/... ./services/audit/... ./services/tools/...

test-py: ## testes Python
	uv run pytest -q

lint: ## lint Go e Python
	go vet ./contracts/... ./services/pkg/... ./services/audit/... ./services/tools/...
	uv run ruff check python

contracts: ## valida os JSON Schemas e os exemplos
	go test ./contracts/...
