# ADR 0002: segredos no Vault com AppRole por serviço

**Status:** aceita (fundação)

O Vault roda em modo dev (em memória). O job `vault-init` roda a cada subida e:

- cria um AppRole e uma política por serviço (`services.conf`), que só lê `secret/<serviço>/*`;
- cria os usuários do PostgreSQL de cada serviço e guarda as credenciais no KV v2. A senha é
  reaproveitada se já estiver no Vault, para não derrubar conexões abertas;
- grava role_id e secret_id em `/approle/<serviço>/` num volume. Cada serviço monta só o
  próprio subdiretório (`volume.subpath`), somente leitura;
- copia do `.env` para o Vault os segredos de clients do Keycloak e a chave da OpenAI.

Nenhum serviço de negócio recebe segredo por variável de ambiente. O `.env` (fora do Git) só
alimenta o que precisa do segredo na partida: bancos, Keycloak, o próprio Vault dev e o
`vault-init`.

Consequência: se o container do Vault for recriado, tudo é gerado de novo e os serviços que
dependem do `vault-init` são reiniciados pelo compose (`depends_on.restart: true`).
Em produção seria Vault em modo servidor, com auto-unseal e credenciais dinâmicas do banco.
