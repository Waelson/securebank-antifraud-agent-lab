# Job vault-init: psql (para criar os usuários dos bancos) + CLI do Vault.
ARG VAULT_IMAGE=hashicorp/vault:2.2.2
FROM ${VAULT_IMAGE} AS vault
FROM postgres:18-alpine
COPY --from=vault /bin/vault /usr/local/bin/vault
COPY init.sh services.conf /vault-init/
ENTRYPOINT ["/bin/sh", "/vault-init/init.sh"]
