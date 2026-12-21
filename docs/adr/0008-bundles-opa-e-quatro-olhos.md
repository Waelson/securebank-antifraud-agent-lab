# ADR 0008: Bundles OPA assinados e data.config com quatro olhos

**Status:** aceita (fase 3)

- **OPA embutido, decisão local.** A API de casos e a execução do MED avaliam
  `analista.acoes` com a biblioteca `rego` dentro do processo (`services/pkg/opax`). Não há
  PDP em rede no caminho da decisão: a latência é de microssegundos e a indisponibilidade do
  servidor de políticas não derruba a análise (o serviço continua com a última revisão).
  Antes de carregar o primeiro bundle o serviço nega tudo e o `readyz` fica vermelho.
- **Duas fontes, um bundle.** O Rego vem do Git (`policies/`, revisado em PR e testado com
  `opa test`), e o `data.config` (limites do N2 por segmento, kill switch do MED, idade máxima
  do MFA, justificativa mínima, vínculos de conflito de interesse) vem do Postgres do serviço
  `politicas`. O servidor monta um bundle OPA de verdade (`.manifest`, `data.json`, Rego),
  com revisão `analista-c<config_id>-<hash do Rego e do config>`, e assina com HS256 (chave
  no Vault, a mesma em quem assina e quem verifica). Bundle com assinatura inválida é
  descartado.
- **Distribuição por polling com ETag.** Os serviços pedem o bundle a cada 5 s com
  `If-None-Match`; sem mudança a resposta é 304. A troca da política é atômica (o `PreparedEvalQuery`
  novo substitui o antigo) e não exige reinício. Polling simples foi escolhido no lugar de
  push (SSE, long polling) porque cabe no laboratório e o atraso de até 5 s é aceitável.
- **Quatro olhos no banco, não na UI.** Uma proposta guarda quem propôs, a justificativa e a
  versão base. Aprovar exige outro `gestor_risco` (o próprio autor recebe 403) e falha com
  409 se a versão ativa mudou depois da proposta. A troca da versão ativa e o evento
  `policy.config_changed` (antes/depois, quem propôs, quem aprovou, revisão) saem na mesma
  transação (outbox), então a auditoria tem toda mudança de limite.
- **Validação antes de aceitar.** Toda proposta é compilada e avaliada com o Rego atual
  (input de prova) antes de ser gravada; um `data.config` que quebra a política nunca chega a
  ser proposto.
- **A revisão vai junto com cada decisão.** `case.updated`, `case.decided` e `med.requested`
  carregam o pacote, a revisão e os motivos de negação, o que permite responder "com qual
  política esta decisão foi tomada" pela auditoria.
