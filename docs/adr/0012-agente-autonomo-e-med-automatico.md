# ADR 0012: agente autônomo por evento e MED automático pela política

**Status:** aceita (fase 6)

- **O worker propõe, a política decide.** O worker do agente consome `case.opened`, investiga
  com o mesmo laço do agente assistido (MCP, allowlist, validador de citações) e, se o dossiê
  recomenda fraude, chama `propose_med` no `mcp-med`. Quem decide é a execução do MED, pela
  política `med.autonomia`, com fatos das fontes oficiais: o caso, os sinais e o dossiê gravado
  na API de casos (`/cases/{id}/facts?output_id=`) e a liquidação no core. O que o pedido diz
  sobre o caso não entra no input. Negado, o caso segue na fila do analista com o motivo
  (`agent_med_reasons`) e a proposta fica em `med.requested`.
- **Ferramentas de código.** `claim_investigation`, `attach_agent_output` e `propose_med`
  passam pela allowlist com hash, como as outras, mas nunca são entregues ao LLM
  (`tools.CODE_ONLY` no Python, `CodeOnlyTools` no Go). O modelo não tem como pedir um MED.
- **Confiança composta e evidências oficiais.** `confianca_composta = pesos.agente ×
  confiança do agente + pesos.evidencias × evidência`, com a evidência = sinais oficiais
  presentes ÷ `evidencias_para_confianca_total` (chave recente, muitos pagadores em 24 h,
  chave marcada no DICT, recebedor com fraude, recebedor novo para o cliente, aparelho novo ou
  compartilhado, valor atípico). Precedente (casos parecidos) não conta como evidência:
  `evidencias_minimas` exige sinais da transação. O score do modelo não entra no cálculo: as
  transferências marcadas pelos sinais de conta laranja costumam ter score baixo, e o motor já
  decidiu com ele.
- **Limites começam baixos.** Valor por segmento (R$ 2 mil varejo, R$ 5 mil alta renda e PJ),
  20 MEDs automáticos por dia, confiança composta ≥ 0,8, confiança do agente ≥ 0,75, pelo menos
  dois sinais e duas citações, tipologias permitidas. Tudo em `data.config`, com quatro olhos.
- **Limite diário atômico.** Depois que a política permite, a execução do MED faz `INCR` numa
  chave do Redis por dia (fuso `America/Sao_Paulo`). Passou do limite: `DECR` e negação. O SPI
  recusou: `DECR`. Redis fora: nega (fail-closed). A chave não tem TTL porque o Redis do
  laboratório descarta chaves com TTL quando enche (`volatile-lru`); fica uma chave pequena por
  dia. 21 propostas simultâneas com 20 vagas dão exatamente 20 MEDs.
- **Dois kill switches, sem quatro olhos para desligar.** `med_automatico` (em
  `med.autonomia`) e `worker` (em `mcp.ferramentas`, `clientes.agente-autonomo.habilitado`).
  `POST /policy/{bundle}/kill-switch`, por um gestor de risco ou supervisor, grava uma versão
  ativa (`kind=kill_switch`) e os serviços param na próxima revisão do bundle (segundos).
  Religar é uma proposta normal, com quatro olhos. Os dois começam desligados.
- **Client próprio para o worker.** `agente-autonomo` (client credentials, `actor_type=agent`,
  `aud` dos quatro MCP), separado do `agente-investigador`, que continua só para a avaliação.
  Assim o kill switch do worker não derruba o `make agent-eval`, e só o worker alcança o
  `mcp-med`. Desvio do plano: ele previa reaproveitar o `agente-investigador`.
- **Idempotência por caso e versão.** `claim_investigation` grava `(case_id, versão do
  agente)` em `agent_investigations`: o mesmo `case.opened` de novo não investiga duas vezes.
  Uma reserva `running` parada há mais de 5 min (worker caiu) pode ser retomada. A execução do
  MED também é idempotente por caso (`replayed`).
- **Orçamento e falhas.** Cota de investigações por hora, evento mais velho que 10 min
  ignorado, 2 min por investigação (o laço do LLM fica com 90 s), três tentativas com backoff e
  depois `dlq.agente` com o evento original e o erro. Transferência ainda não liquidada no SPI:
  a proposta espera e tenta de novo algumas vezes antes de ficar negada.
- **Rede.** O container do agente só está na rede `agente` (interna): servidores MCP, Kafka,
  Vault, Keycloak, Langfuse e OTel. A OpenAI só pelo `egress-proxy` (Go, túnel `CONNECT` para
  `api.openai.com:443`; o resto é 403 e log). Não alcança o PostgreSQL nem a internet:
  `securebank-agent netcheck`, rodado de dentro do container por `make check-fase6`, confere.
  O worker roda como thread do mesmo processo da API do agente para não custar outro container
  no Mac.
- **Humano por cima.** O MED do agente decide o caso como fraude (`decided_by_agent`,
  `case.decided` com `actor.type=agent`) e aparece na UI com o selo "Executado pelo agente". Um
  N2 ou supervisor pode contestar (`contest_agent_med` em `analista.acoes`), o que fica no caso,
  na auditoria e na taxa de contestação das métricas. A rotulagem do ML ignora decisões que
  não são de um humano, para o agente não treinar o modelo com as próprias decisões.
