#!/bin/sh
# Grava a chave da OpenAI no Vault (secret/agent-worker/openai) sem deixá-la no disco.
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
  sh -c 'vault kv put secret/agent-worker/openai api_key="$OPENAI_KEY" >/dev/null'
echo "gravada em secret/agent-worker/openai"
