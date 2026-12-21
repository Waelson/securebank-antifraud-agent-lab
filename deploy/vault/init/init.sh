#!/bin/sh
# vault-init: prepara o Vault (modo dev, em memória) a cada subida.
#  1. habilita AppRole e cria um role + política por serviço (services.conf);
#  2. cria os usuários do PostgreSQL de cada serviço e guarda as credenciais no KV v2;
#  3. copia para o Vault os segredos de clients do Keycloak e a chave da OpenAI (.env);
#  4. entrega role_id e secret_id de cada serviço em /approle/<serviço>/ (volume).
# Nenhum serviço recebe segredo por variável de ambiente: só o próprio AppRole.
set -eu

export VAULT_ADDR="${VAULT_ADDR:-http://vault:8200}"
: "${VAULT_TOKEN:?VAULT_TOKEN ausente}"
: "${POSTGRES_PASSWORD:?POSTGRES_PASSWORD ausente}"
PGHOST="${PGHOST:-postgres}"
PGPORT="${PGPORT:-5432}"
PGUSER="${PGUSER:-postgres}"
export PGHOST PGPORT PGUSER PGPASSWORD="$POSTGRES_PASSWORD"
OUT=/approle
SERVICE_UID=65532   # usuário nonroot das imagens distroless

log() { echo "[vault-init] $*"; }
rand() { head -c 32 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 32; }

log "aguardando o Vault em $VAULT_ADDR"
i=0
until vault status >/dev/null 2>&1; do
  i=$((i+1)); [ $i -gt 60 ] && { log "Vault não respondeu"; exit 1; }
  sleep 1
done

log "aguardando o PostgreSQL em $PGHOST"
i=0
until pg_isready -q; do
  i=$((i+1)); [ $i -gt 60 ] && { log "PostgreSQL não respondeu"; exit 1; }
  sleep 1
done

vault auth list -format=json | grep -q '"approle/"' || vault auth enable approle >/dev/null
vault secrets list -format=json | grep -q '"secret/"' || vault secrets enable -path=secret kv-v2 >/dev/null

# Garante o usuário do banco. Reaproveita a senha que já está no Vault, para não
# derrubar conexões abertas quando o job roda de novo sem o Vault ter reiniciado.
ensure_db_user() { # serviço banco papel
  svc=$1; db=$2; role=$3
  user="${db}_${role}"
  # dbpass, não pass: as variáveis do sh são globais e "pass" é a do laço owner/app
  dbpass=$(vault kv get -field=password "secret/$svc/database" 2>/dev/null || true)
  [ -n "$dbpass" ] || dbpass=$(rand)

  if psql -d postgres -tAc "SELECT 1 FROM pg_roles WHERE rolname = '$user'" | grep -q 1; then
    psql -q -d postgres -c "ALTER ROLE \"$user\" WITH LOGIN PASSWORD '$dbpass'"
  else
    psql -q -d postgres -c "CREATE ROLE \"$user\" WITH LOGIN PASSWORD '$dbpass'"
  fi
  if [ "$role" = owner ]; then
    psql -d postgres -tAc "SELECT 1 FROM pg_database WHERE datname = '$db'" | grep -q 1 \
      || psql -q -d postgres -c "CREATE DATABASE \"$db\" OWNER \"$user\""
    psql -q -d postgres -c "REVOKE ALL ON DATABASE \"$db\" FROM PUBLIC"
    psql -q -d "$db" -c "REVOKE CREATE ON SCHEMA public FROM PUBLIC"
  else
    # O usuário de aplicação conecta, mas só recebe permissões pelas migrações.
    psql -q -d postgres -c "GRANT CONNECT ON DATABASE \"$db\" TO \"$user\""
    psql -q -d "$db" -c "GRANT USAGE ON SCHEMA public TO \"$user\""
  fi
  vault kv put "secret/$svc/database" host="$PGHOST" port="$PGPORT" dbname="$db" \
    username="$user" password="$dbpass" >/dev/null
  log "  banco: $user em $db (secret/$svc/database)"
}

# Bancos com dono precisam existir antes dos usuários app.
for pass in owner app; do
  grep -v '^[[:space:]]*#' /vault-init/services.conf | while read -r svc dbspec; do
    [ -n "${svc:-}" ] || continue
    [ -n "${dbspec:-}" ] || continue
    db=${dbspec%%:*}; role=${dbspec##*:}
    [ "$role" = "$pass" ] && ensure_db_user "$svc" "$db" "$role"
  done
done

# Fase 5: banco do Langfuse (self-hosted). O Langfuse lê a URL do banco por variável de
# ambiente (não sabe ler do Vault), então a senha vem do .env, como a do Keycloak.
if [ -n "${LANGFUSE_DB_PASSWORD:-}" ]; then
  if psql -d postgres -tAc "SELECT 1 FROM pg_roles WHERE rolname = 'langfuse'" | grep -q 1; then
    psql -q -d postgres -c "ALTER ROLE langfuse WITH LOGIN PASSWORD '$LANGFUSE_DB_PASSWORD'"
  else
    psql -q -d postgres -c "CREATE ROLE langfuse WITH LOGIN PASSWORD '$LANGFUSE_DB_PASSWORD'"
  fi
  psql -d postgres -tAc "SELECT 1 FROM pg_database WHERE datname = 'langfuse'" | grep -q 1 \
    || psql -q -d postgres -c "CREATE DATABASE langfuse OWNER langfuse"
  log "  banco: langfuse (Langfuse self-hosted)"
fi

# Fase 4: o RAG usa pgvector. CREATE EXTENSION exige superusuário, então fica aqui (a
# migração do rag-migrate só usa o tipo vector).
if psql -d postgres -tAc "SELECT 1 FROM pg_database WHERE datname = 'rag'" | grep -q 1; then
  psql -q -d rag -c "CREATE EXTENSION IF NOT EXISTS vector"
  log "  pgvector: extensão vector no banco rag"
fi

grep -v '^[[:space:]]*#' /vault-init/services.conf | while read -r svc dbspec; do
  [ -n "${svc:-}" ] || continue
  log "AppRole: $svc"
  vault policy write "$svc" - >/dev/null <<POLICY
path "secret/data/$svc/*"     { capabilities = ["read"] }
path "secret/metadata/$svc/*" { capabilities = ["read", "list"] }
POLICY
  vault write -f "auth/approle/role/$svc" token_policies="$svc" token_ttl=1h token_max_ttl=24h \
    secret_id_ttl=0 token_type=service >/dev/null
  mkdir -p "$OUT/$svc"
  vault read -field=role_id "auth/approle/role/$svc/role-id" > "$OUT/$svc/role_id"
  vault write -f -field=secret_id "auth/approle/role/$svc/secret-id" > "$OUT/$svc/secret_id"
  chown -R "$SERVICE_UID:$SERVICE_UID" "$OUT/$svc"
  chmod 0500 "$OUT/$svc"; chmod 0400 "$OUT/$svc"/*
done

# Segredos de clients do Keycloak (gerados no .env e importados no realm).
put_client() { # serviço client_id variável
  val=$(eval "printf '%s' \"\${$3:-}\"")
  if [ -n "$val" ]; then
    vault kv put "secret/$1/keycloak" client_id="$2" client_secret="$val" >/dev/null
    log "  keycloak: client $2 (secret/$1/keycloak)"
  fi
}
put_client lab-smoke     lab-smoke     KC_SECRET_LAB_SMOKE
put_client core          core          KC_SECRET_CORE
put_client fraud         antifraude    KC_SECRET_ANTIFRAUDE
put_client simulator     simulador     KC_SECRET_SIMULADOR
put_client bff-simulador bff-simulador KC_SECRET_BFF_SIMULADOR
# fase 3
put_client bff-analise   bff-analise   KC_SECRET_BFF_ANALISE
put_client casos         casos         KC_SECRET_CASOS
put_client med           servico-med   KC_SECRET_SERVICO_MED
# fase 4
put_client rag           rag-ingestao  KC_SECRET_RAG_INGESTAO
put_client bff-rag       bff-rag       KC_SECRET_BFF_RAG
# fase 5: servidores MCP (token de serviço para casos, pseudonimizador, RAG e bundles)
put_client mcp-casos        mcp-casos        KC_SECRET_MCP_CASOS
put_client mcp-clientes     mcp-clientes     KC_SECRET_MCP_CLIENTES
put_client mcp-conhecimento mcp-conhecimento KC_SECRET_MCP_CONHECIMENTO
# fase 6: servidor MCP do MED (propose_med -> execução do MED)
put_client mcp-med          mcp-med          KC_SECRET_MCP_MED
# O worker do agente tem dois clients: o assistente (token exchange em nome do analista) e o
# investigador (client credentials, sem humano: avaliação e, na fase 6, o worker por evento).
if [ -n "${KC_SECRET_AGENTE_ASSISTENTE:-}" ]; then
  vault kv put secret/agent-worker/keycloak-assistente client_id=agente-assistente \
    client_secret="$KC_SECRET_AGENTE_ASSISTENTE" >/dev/null
  log "  keycloak: client agente-assistente (secret/agent-worker/keycloak-assistente)"
fi
if [ -n "${KC_SECRET_AGENTE_INVESTIGADOR:-}" ]; then
  vault kv put secret/agent-worker/keycloak-investigador client_id=agente-investigador \
    client_secret="$KC_SECRET_AGENTE_INVESTIGADOR" >/dev/null
  log "  keycloak: client agente-investigador (secret/agent-worker/keycloak-investigador)"
fi
# Fase 6: o worker autônomo tem client próprio (agente-autonomo): kill switch separado da
# avaliação e o único que alcança o mcp-med. O smoke da fase 6 recebe uma cópia para disparar
# 21 propostas ao mesmo tempo (teste do limite diário); fora do laboratório, isso não existiria.
if [ -n "${KC_SECRET_AGENTE_AUTONOMO:-}" ]; then
  for svc in agent-worker lab-smoke; do
    vault kv put "secret/$svc/keycloak-autonomo" client_id=agente-autonomo \
      client_secret="$KC_SECRET_AGENTE_AUTONOMO" >/dev/null
  done
  log "  keycloak: client agente-autonomo (secret/{agent-worker,lab-smoke}/keycloak-autonomo)"
fi

# Chave de assinatura dos bundles do OPA (HS256): o servidor de políticas assina, a API de
# casos e a execução do MED verificam. Um bundle sem assinatura válida não é carregado.
if [ -n "${BUNDLE_SIGNING_KEY:-}" ]; then
  for svc in politicas casos med mcp-casos mcp-clientes mcp-conhecimento mcp-med; do
    vault kv put "secret/$svc/bundle-signing" key="$BUNDLE_SIGNING_KEY" key_id=securebank-lab >/dev/null
  done
  log "  chave dos bundles: secret/{politicas,casos,med,mcp-*}/bundle-signing"
fi

# Usuários de laboratório do smoke da fase 3 (lab.n1, lab.n2, lab.gestor1, lab.gestor2): a
# senha e o segredo TOTP ficam só aqui, lidos pelo AppRole do smoke.
if [ -n "${KC_SECRET_LAB_ANALISTA:-}" ]; then
  vault kv put secret/lab-smoke/analista client_id=lab-analista client_secret="$KC_SECRET_LAB_ANALISTA" \
    password="${KC_LAB_USER_PASSWORD:-}" totp_secret="${KC_LAB_TOTP_SECRET:-}" >/dev/null
  log "  smoke: usuários de laboratório em secret/lab-smoke/analista"
fi

# Senha do Redis (feature store, fase 2): só para quem lê ou grava o estado das features.
# Fase 6: a execução do MED guarda ali o limite diário de MEDs automáticos (INCR atômico).
if [ -n "${REDIS_PASSWORD:-}" ]; then
  for svc in fraud ml-featurestore med; do
    vault kv put "secret/$svc/redis" host=redis port=6379 password="$REDIS_PASSWORD" >/dev/null
    log "  redis: secret/$svc/redis"
  done
fi

# Chave da OpenAI: só no Vault, lida pelo worker do agente (fase 5) e pelo processador do
# RAG (embeddings, fase 4). Sem a chave, o RAG usa o modelo local de embeddings.
if [ -n "${OPENAI_API_KEY:-}" ]; then
  for svc in agent-worker rag-processador; do
    vault kv put "secret/$svc/openai" api_key="$OPENAI_API_KEY" >/dev/null
  done
  log "  chave da OpenAI gravada em secret/{agent-worker,rag-processador}/openai"
else
  log "  OPENAI_API_KEY vazia: a chave pode ser gravada depois com 'make vault-openai'"
fi

# Fase 5: pseudonimizador. A chave HMAC fica no Vault; o mapa token -> valor real também, em
# secret/pseudonimizador/mapa/<token>, e só o pseudonimizador grava lá (política própria).
# O Vault dev perde o mapa ao reiniciar: os tokens voltam iguais (HMAC), o mapa é regravado
# na próxima consulta.
if [ -n "${PSEUDO_KEY:-}" ]; then
  vault kv put secret/pseudonimizador/chave key="$PSEUDO_KEY" >/dev/null
  vault policy write pseudonimizador - >/dev/null <<POLICY
path "secret/data/pseudonimizador/*"          { capabilities = ["read"] }
path "secret/metadata/pseudonimizador/*"      { capabilities = ["read", "list"] }
path "secret/data/pseudonimizador/mapa/*"     { capabilities = ["create", "update", "read"] }
POLICY
  log "  pseudonimizador: chave e política de escrita do mapa"
fi

# Fase 5: chaves de API do Langfuse (projeto criado na subida pelo LANGFUSE_INIT_*). O agente
# manda os traces; o smoke lê de volta para conferir que nenhum dado pessoal chegou lá.
if [ -n "${LANGFUSE_PUBLIC_KEY:-}" ] && [ -n "${LANGFUSE_SECRET_KEY:-}" ]; then
  for svc in agent-worker lab-smoke; do
    vault kv put "secret/$svc/langfuse" public_key="$LANGFUSE_PUBLIC_KEY" secret_key="$LANGFUSE_SECRET_KEY" >/dev/null
  done
  log "  langfuse: chaves em secret/{agent-worker,lab-smoke}/langfuse"
fi

log "pronto"
