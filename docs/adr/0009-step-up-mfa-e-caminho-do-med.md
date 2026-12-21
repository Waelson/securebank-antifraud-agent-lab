# ADR 0009: Step-up de MFA no BFF e o caminho do MED pelo analista

**Status:** aceita (fase 3)

- **MFA recente pela claim `auth_time`.** O login no Keycloak sempre pede senha e TOTP. O
  token do BFF da análise leva `auth_time` (mapper de nota de sessão `AUTH_TIME`), e os
  serviços calculam `mfa_age_s = agora - auth_time`. A política exige
  `mfa_age_s <= data.config.mfa_max_idade_s` (300 s) para `request_med`. Sem `auth_time` a
  idade é desconhecida e o MED é negado.
- **Step-up no BFF.** `GET /auth/step-up?return=<caminho local>` inicia um novo
  Authorization Code + PKCE com `prompt=login&max_age=0`: o Keycloak pede a senha e o TOTP de
  novo mesmo com a sessão SSO ativa. Na volta, o BFF troca os tokens da sessão existente (o
  cookie não muda) e redireciona para o caminho pedido (só caminhos locais, contra open
  redirect). A UI mostra há quanto tempo o segundo fator foi confirmado e oferece o step-up
  quando a política nega por MFA.
- **Duas avaliações, dois donos.** A API de casos avalia a política antes de encaminhar (para
  dar o motivo na hora e registrar a negação) e repassa o token do analista. A execução do
  MED avalia de novo com os fatos que ela mesma busca: o caso na API de casos (com token
  próprio) e a liquidação no core (`settlement_status` e `e2e_id`). Assim, quem pede o MED não
  consegue forjar "liquidada" ou o valor, e a regra vale mesmo se alguém chamar a execução do
  MED direto.
- **Credencial do MED isolada.** Só o serviço `execucao-med` tem o segredo do client
  `servico-med`, o único que o SPI aceita em `/spi/med/requests`. O analista (e, na fase 6, o
  agente) nunca vê essa credencial: pede ao serviço, que decide pela política.
- **Smoke sem navegador, mas como navegador.** O password grant do Keycloak não registra
  `auth_time`, então o smoke da fase 3 entra pelo formulário de login (código + PKCE, senha,
  TOTP) com usuários de laboratório que já têm TOTP cadastrado. O segredo TOTP fica no Vault,
  lido só pelo AppRole do smoke.
