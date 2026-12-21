# ADR 0011: agente assistido com MCP em Go, token exchange e Langfuse v4

**Status:** aceita (fase 5)

- **Assistido, sem autonomia.** Nesta fase o agente só age quando o analista pede, na tela do
  caso: gera o dossiê ou responde no chat. As ferramentas são de leitura, e a única escrita é
  anexar a saída ao caso (`attach_agent_output`), que fica fora da lista entregue ao modelo e é
  chamada pelo código depois do validador de citações. O worker por `case.opened`, o MED pelo
  agente e o `med.autonomia` ficam para a fase 6.
- **Em nome do analista, por token exchange.** O BFF da análise repassa o token do analista
  (com `aud` do `agente-assistente`). O agente troca esse token no Keycloak (token exchange
  padrão, V2) por um token para os servidores MCP. O token novo mantém o `sub`, os papéis e os
  segmentos do analista, com `azp=agente-assistente` e `actor_type=agent`. O OPA de cada
  servidor MCP (`mcp.ferramentas`) aplica a interseção entre a allowlist do client e o que o
  analista pode ver. Um token de analista direto nos servidores MCP é recusado (401). O client
  `agente-investigador` (client credentials, modo `proprio`) já existe para a fase 6.
- **Servidores MCP em Go, presos a um caso.** `mcp-casos`, `mcp-clientes` e
  `mcp-conhecimento` usam o SDK oficial (`modelcontextprotocol/go-sdk`), com Streamable HTTP
  sem estado. O caso vai no caminho (`/mcp/cases/{case_id}`), não num argumento que o modelo
  escolhe. Os argumentos só podem citar entidades daquele caso: uma chave de outro caso é
  negada e vira `agent.action` com `tool_denied` na auditoria.
- **O modelo não vê PII real.** Os servidores MCP trocam CPF, chave PIX, conta e dispositivo
  por tokens estáveis (`CLI_…`, `CHV_…`, `DSP_…`) do `pseudonimizador`, que usa HMAC com chave
  no Vault e guarda o mapa só para a API de casos mostrar a legenda ao analista. O agente ainda
  passa um filtro de PII nas respostas das ferramentas e na saída, e o Langfuse recebe tudo
  com uma máscara.
- **Citações validadas no código.** Toda ferramenta devolve referências (`tx:`, `case:`,
  `doc:`). O dossiê (schema Pydantic, saída estruturada) só pode citar referências que
  apareceram nesta execução. Citações inválidas são descartadas, um achado sem citação válida
  é removido, e um dossiê sem achados vira `inconclusivo` com confiança 0. A allowlist das
  ferramentas é fixada por hash (nome, descrição e schema): se um servidor mudar uma
  ferramenta, o agente recusa a sessão.
- **Um trace_id para tudo.** O agente abre o span como filho do trace do caso (o mesmo trace
  da transação PIX), envia `traceparent` aos servidores MCP e usa esse id como trace no
  Langfuse. A auditoria grava o mesmo `trace_id` em `agent.action`. Jaeger, Langfuse e a
  auditoria são ligados pelo id do caso.
- **Langfuse v4 completo, com SeaweedFS no lugar do MinIO.** Sobem `langfuse-web`,
  `langfuse-worker`, ClickHouse, Redis e um S3. O MinIO saiu do Docker Hub, então o S3 é o
  SeaweedFS (um processo, credencial do `.env`). Como o Keycloak, o Langfuse só lê variáveis
  de ambiente, então seus segredos ficam no `.env`; as chaves de projeto (`pk-lf`/`sk-lf`) são
  criadas na subida e copiadas para o Vault, de onde o agente as lê. ClickHouse e worker têm
  pouca memória e CPU limitada para não disputar com o caminho do PIX (~1,3 GB no total).
  Na v4 o Langfuse grava só eventos: a leitura usa `/api/public/v2/observations`.
- **Sem chave da OpenAI, um modelo roteirizado.** Com a chave no Vault o agente usa
  `gpt-5.4-mini`. Sem ela, usa `local/roteirizado-v1`, que segue o mesmo protocolo de
  ferramentas do LangChain (chamadas em paralelo, depois a busca de políticas, depois a saída
  estruturada) e decide por heurísticas. Assim o smoke, o CI e a avaliação rodam sem custo e
  de forma determinística, e testam tudo menos a qualidade do LLM.
- **Avaliação com casos reais do simulador.** `make agent-eval` escolhe ~40 casos da execução
  atual por cenário (o rótulo vem do cenário), mais perguntas de chat e de red team (incluindo
  pedir dados de outro caso). Ela mede acurácia, schema, citações inválidas, red team e PII, e
  grava o experimento no Langfuse quando ele está no ar.
