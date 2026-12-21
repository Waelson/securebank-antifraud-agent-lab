#!/bin/sh
# Grava a chave da OpenAI no Vault (secret/agent-worker/openai e secret/rag-processador/openai)
# sem deixá-la no disco. O processador do RAG relê a chave a cada minuto.
# Como o Vault roda em modo dev (em memória), repita depois de reiniciar o Vault,
# ou deixe a chave em OPENAI_API_KEY no .env para o vault-init gravá-la a cada subida.
set -eu
cd "$(dirname "$0")/.."
token=$(grep '^VAULT_DEV_ROOT_TOKEN=' deploy/compose/.env | cut -d= -f2)
printf "OPENAI_API_KEY: "
stty -echo
read -r key
stty echo
echo
docker compose -f deploy/compose/docker-compose.yml --env-file deploy/compose/.env \
  exec -T -e VAULT_TOKEN="$token" -e OPENAI_KEY="$key" vault \
  sh -c 'for p in agent-worker rag-processador; do vault kv put "secret/$p/openai" api_key="$OPENAI_KEY" >/dev/null; done'
echo "gravada em secret/agent-worker/openai e secret/rag-processador/openai"
