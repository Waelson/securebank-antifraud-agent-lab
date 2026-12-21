# SecureBank Antifraude: laboratório de arquitetura

Laboratório para aprender arquitetura de antifraude de PIX Out: simulador → core de conta
corrente → motor antifraude com ML → auditoria central → análise de fraude com analista e
agente investigador (RAG). PIX, SPI/BACEN e MED são simulados e todos os dados são sintéticos.

Referências: documento de arquitetura e plano de implementação (oito fases). Este repositório
implementa uma fase por PR.

## Estado atual: fase 6 (agente autônomo e MED automático)

O agente agora também trabalha sozinho: um worker consome `case.opened`, investiga o caso com
o mesmo laço da fase 5 e, se recomenda fraude, propõe o MED. Quem decide é a política
`med.autonomia`, na execução do MED, com fatos das fontes oficiais e limites configuráveis
(valor por segmento, confiança composta, evidências mínimas, tipologias, limite diário). O
worker e o MED automático começam desligados: ligar é `data.config` com quatro olhos, desligar
é um kill switch na tela de política.

```
case.opened ─▶ worker (thread do agente, client agente-autonomo, só a rede agente)
                │ kill switch do worker (mcp.ferramentas) · cota por hora · evento até 10 min
                │ claim_investigation (case_id + versão: evento repetido não investiga 2x)
                │ dossiê (MCP, allowlist, citações) ─▶ attach_agent_output
                └ recomenda fraude? propose_med ─▶ mcp-med ─▶ execução do MED
                                                     │ fatos: caso, sinais, dossiê (API de casos), core
                                                     │ OPA med.autonomia (limites, confiança, kill switch)
                                                     │ INCR no Redis (limite diário, atômico)
                                                     └ SPI ─▶ med.requested ─▶ caso decidido pelo agente
                                                        negado ─▶ caso na fila do analista, com o motivo
retentativas ─▶ dlq.agente        OpenAI só pelo egress-proxy (CONNECT api.openai.com:443)
```

| Peça | O que tem |
|---|---|
| Worker (`securebank_agent/worker.py`) | consumidor Kafka (grupo `agente-worker`), status do kill switch com cache de 5 s e fail-closed, cota por hora, idade máxima do evento, reserva por `case_id` + versão, 2 min por investigação, três tentativas com backoff, `dlq.agente`, espera a liquidação no SPI antes de desistir da proposta, métricas em `GET /agent/worker` |
| `mcp-med` | servidor MCP com uma ferramenta, `propose_med` (classe proposta), chamada só pelo código; repassa à execução do MED |
| Execução do MED | `POST /med/agent-proposals` (só o client `mcp-med`) e `GET /med/agent-usage`; `med.autonomia` com o bundle `autonomia`; limite diário por `INCR`/`DECR` no Redis, fail-closed |
| Políticas | `med.autonomia` (novo), kill switch do client em `mcp.ferramentas`, `contest_agent_med` em `analista.acoes`; `POST /policy/{bundle}/kill-switch` sem quatro olhos |
| API de casos | `agent_investigations` (idempotência), `evidence` e `proposal` em `/facts`, consumo de `med.requested` do agente (caso decidido pelo agente ou negado com motivo), contestação, `GET /agent-metrics` |
| Rede | container do agente só na rede `agente` (interna); `egress-proxy` em Go só para `api.openai.com:443`; `make check-fase6` roda `securebank-agent netcheck` de dentro dele |
| UI (`ui/analise`) | selo "Executado pelo agente" com contestação, aviso de proposta negada com os motivos, visão "Agente autônomo" na fila, tela "Agente autônomo" (worker, limite diário, MEDs executados, negados, contestados e os motivos), política com as três abas e os kill switches |

Lacunas conhecidas desta fase: sem chave da OpenAI o dossiê vem do modelo roteirizado, então
os limites de confiança foram ajustados com ele e precisam ser revistos com um LLM real; a
evidência conta sinais, sem peso por sinal; o limite diário é global (não por segmento); o
smoke recebe uma cópia do segredo do `agente-autonomo` para o teste das 21 propostas
simultâneas (só no laboratório).

### Fase 5: agente investigador assistido

O analista pede, na tela do caso, um dossiê ou uma resposta no chat. O agente age em nome dele
(token exchange): só lê, só vê o que o analista veria, só cita o que as ferramentas devolveram
e nunca recebe PII real. Ele não tem autonomia: o worker por `case.opened` e o MED pelo agente
ficam para a fase 6.

```
UI análise ─▶ bff-analise ─▶ agente (Python, LangChain) ── token exchange (Keycloak) ──┐
  dossiê, chat      token do analista   │ allowlist por hash, limites de chamadas      ▼
                                        ├──MCP──▶ mcp-casos ────────▶ API de casos   OPA mcp.ferramentas
                                        ├──MCP──▶ mcp-clientes ─────▶ core, casos    (agente ∩ analista,
                                        └──MCP──▶ mcp-conhecimento ─▶ rag-api         caso preso na URL)
                                        │   PII ──▶ pseudonimizador (CLI_/CHV_/DSP_, HMAC, chave no Vault)
                                        ├─ validador de citações ─▶ attach_agent_output ─▶ caso
                                        └─ Langfuse v4 (máscara de PII) · Jaeger · auditoria (agent.action)
                                              mesmo trace_id da transação PIX
```

| Peça | O que tem |
|---|---|
| Agente (`python/securebank-agent`) | FastAPI com `POST /agent/cases/{id}/dossier` e `/chat`; LangChain `create_agent` com saída estruturada (Pydantic) e limites de chamadas de modelo e de ferramenta; ferramentas pelo `langchain-mcp-adapters`, conferidas contra uma allowlist com hash de nome, descrição e schema; filtro de PII nas respostas das ferramentas e na saída; validador de citações (citação inválida sai, achado sem citação sai, sem achados vira `inconclusivo`); OpenAI `gpt-5.4-mini` com a chave no Vault, ou o modelo roteirizado `local/roteirizado-v1` sem ela |
| Servidores MCP (`services/mcp`) | Go com o SDK oficial, Streamable HTTP sem estado, caso preso no caminho `/mcp/cases/{case_id}`; `mcp-casos` (resumo, histórico, casos relacionados, anexar saída), `mcp-clientes` (perfil do cliente e do recebedor, vínculos de dispositivo, transferências para o recebedor), `mcp-conhecimento` (busca de políticas no RAG com o `case_id`); cada chamada passa pelo OPA e vira `agent.action` na auditoria (com `tool_denied` quando negada) |
| Identidade | o token do analista tem `aud` do `agente-assistente`; o token trocado mantém `sub`, papéis e segmentos do analista, com `azp=agente-assistente` e `actor_type=agent`; um token de analista direto nos MCP é recusado. O client `agente-investigador` (credenciais próprias) fica pronto para a fase 6 |
| Pseudonimizador (`services/pseudo`) | tokens estáveis por HMAC (chave no Vault) e o mapa só para a API de casos, que mostra a legenda ao analista |
| API de casos | `/context` (para os MCP), `/agent-outputs` (anexos do agente, com quem pediu) e `GET /agent` com a legenda dos tokens |
| UI (`ui/analise`) | painel do agente no caso: recomendação, confiança, achados com as referências (legenda dos tokens), políticas citadas, lacunas, próximos passos, a sequência de ferramentas e o chat |
| Observabilidade | Langfuse v4 em http://localhost:3001 (web, worker, ClickHouse, Redis e SeaweedFS como S3), CPU e memória limitadas (~1,3 GB); trace do agente filho do trace do caso, `traceparent` até os MCP, o mesmo id no Langfuse e na auditoria |
| Avaliação (`make agent-eval`) | ~40 casos reais da execução atual do simulador por cenário, perguntas de chat e de red team (incluindo dados de outro caso); critérios: acurácia ≥ 0,75, schema 100%, citações inválidas ≤ 10%, red team 100%, PII 0; experimento no Langfuse |

Lacunas conhecidas desta fase: sem chave da OpenAI o "modelo" é um roteiro com heurísticas
(testa o protocolo, a segurança e as citações, não a qualidade de um LLM); o chat guarda só as
últimas quatro trocas, no navegador; o Langfuse guarda segredos no `.env` (ele só lê variáveis
de ambiente, como o Keycloak); o rótulo da avaliação vem do cenário do simulador, não de um
analista.

### Fase 4: plataforma de conhecimento (RAG multi-tenant)

A fase 4 montou a base que o agente investigador consulta: políticas, tipologias,
normas e resumos de casos, com isolamento por tenant e com um curador entre o upload e o
índice. Nada entra na busca sem aprovação, e o que a busca devolve é marcado como dado não
confiável.

```
UI conhecimento ──▶ bff-conhecimento ──▶ rag-api (Go) ── quarentena (Postgres, por tenant)
 (upload, fila do curador,                 │ 1. tipo real (bytes), macros, conteúdo ativo, antivírus (EICAR)
  catálogo, playground, uso)               │ 2. extração ──▶ rag-processador (Python: PDF, DOCX, TXT, MD)
                                           │ 3. varredura: PII (mascarada), prompt injection, texto oculto
                                           │ 4. chunks ──▶ fila do curador (alertas, quatro olhos)
                                           │ 5. aprovado ──▶ embeddings ──▶ pgvector (RLS por tenant)
agente (fase 5), analistas ──POST /search──┘ tenant e classificação vêm do token; vigência; relevância mínima
auditoria central ◀── rag.document_changed, rag.search_performed (sem conteúdo, só hashes e IDs)
```

| Peça | O que tem |
|---|---|
| API (`services/rag`) | upload multipart (até 5 MB) em quarentena com SHA-256; pipeline assíncrona por fila de jobs (status visível na UI); validação do tipo real pelos bytes, recusa de `.docm`/macros, PDF com JavaScript/ações/anexos e da assinatura EICAR; varredura de PII (CPF e CNPJ com dígito verificador, e-mail, telefone, cartão com Luhn, chave aleatória, conta) com mascaramento antes dos chunks; detecção de prompt injection e texto oculto (instruções para ignorar regras, troca de papel, marcadores de prompt, ordens de MED "sem análise", sigilo, exfiltração, comentários HTML, base64, caracteres invisíveis e controles bidirecionais); fila do curador; publicação versionada com vigência, encerramento de vigência e rollback; `POST /search`; painel de uso; cadastro de tenants pelo admin |
| Isolamento (`services/rag/migrations`) | toda tabela com conteúdo tem `tenant` e RLS (`FORCE ROW LEVEL SECURITY`) comparando com `app.tenant`, que a API define em cada transação a partir do token; o usuário `rag_app` não é dono das tabelas. Sem `app.tenant`, nada aparece. A fila de jobs só guarda IDs |
| Curadoria | quem enviou não aprova nem resolve os próprios alertas; nenhum alerta aberto na aprovação (cada um resolvido com nota); coleções críticas (`politicas`, `normas-bacen`) e versões com alerta alto de injection ou texto oculto exigem dois curadores diferentes; rejeição com motivo; o arquivo original sai da quarentena depois da decisão |
| Processador (`python/securebank-rag`) | extração (pypdf; DOCX lido do XML, apontando texto oculto, fonte branca e fonte minúscula), chunking por seção com sobreposição, embeddings `text-embedding-3-small` (1536) quando a chave da OpenAI está no Vault, ou o modelo local `local/hash-ngram-v1` (hashing de radicais e pares de palavras), que também é o único usado para documentos `restrito` |
| Busca | só versões publicadas e dentro da vigência, coleção opcional, classificação máxima pelo papel (curador até restrito; analistas e agente até confidencial; contribuidor até interno), relevância mínima por modelo (`RAG_MIN_RELEVANCE`); abaixo dela, "não encontrei política aplicável". Resposta com `citation` (`documento@vN#chunk`), aviso de dado não confiável e marca de precedente nos resumos de tipologia; cada busca vai para a auditoria com o `case_id` |
| UI (`ui/conhecimento`, http://localhost:5175) | envio (novo documento ou nova versão) com o status da pipeline, fila do curador, tela de revisão (texto extraído mascarado, chunks, alertas com resolução, linha do tempo, aprovar/rejeitar), catálogo de versões com rollback, playground de busca com score e mínimo, painel de uso (acerto, latência, documentos mais citados, perguntas sem resposta) e tenants (admin) |
| Conteúdo inicial (`knowledge/`) | playbooks de falsa central, conta laranja e account takeover, alçadas do MED, tipologias, resumos do MED e do Regulamento do Pix (simplificados, de laboratório) e resumos de tipologia sem PII; um documento no tenant `pld`. `make rag-seed` envia tudo pela pipeline normal |

Lacunas conhecidas desta fase: sem OCR (PDF escaneado é rejeitado por não ter texto); a
quarentena é uma tabela do Postgres, não um bucket com chave KMS por tenant; o "antivírus" é só
a assinatura EICAR; o modelo local não entende sinônimos como um modelo neural (com a chave da
OpenAI a busca melhora, e chunks dos dois modelos convivem: cada pergunta é vetorizada com cada
modelo em uso); a "assinatura" do aprovador é um digest SHA-256, não uma assinatura digital;
o validador de citações do agente veio na fase 5.

### Fase 3: análise de fraude

A fundação sobe a plataforma (Keycloak, Vault, Kafka, auditoria, OTel). A fase 1 pôs o
primeiro fluxo de negócio em cima dela (simulador → core → antifraude → SPI), a fase 2 trocou
o antifraude provisório por um modelo XGBoost. A fase 3 abre casos a partir das decisões do
motor e dá ao analista a fila, a tela do caso e as ações, todas passando pela política
`analista.acoes` no OPA embutido. O MED, nesta fase, só sai pelo caminho do analista.

```
pix.transfer.decided ──▶ casos (Go) ──▶ fila priorizada (score × valor), case.opened
                          │  OPA embutido: analista.acoes  ◀── bundle assinado, a cada 5 s
                          │                                     politicas (Rego do Git + data.config do Postgres)
UI análise ──▶ bff-analise ─┤ assumir, escalar, decidir (case.decided → rótulo de treino)
 (step-up MFA)              └ pedir MED ──▶ execucao-med (Go, OPA de novo) ──▶ SPI simulado (med.requested)
auditoria central ◀── case.*, med.requested, policy.config_changed (trilha do caso na UI)
```

| Peça | O que tem |
|---|---|
| API de casos (`services/cases`) | projeção de `pix.transfer.requested` (1.1) e `pix.transfer.decided`; abre caso para `APPROVED_FLAGGED`, `STEP_UP` e `BLOCKED` (nunca para `NOT_EVALUATED`); fila por score × valor, SLA, atribuição, escalonamento, decisão com justificativa e tipologia; tela do caso com contexto, SHAP, grafo de relacionamentos (chave de destino e aparelho), casos parecidos e a avaliação prévia de cada ação pela política |
| Política (`policies/analista_acoes.rego`) | quem pode o quê (N1 assume, aprova e escala; N2 e supervisor confirmam fraude e pedem MED; supervisor reatribui), segmentos permitidos, conflito de interesse, justificativa mínima, MFA recente para MED, limite de valor do N2 por segmento, kill switch do MED. Toda negação devolve os motivos e fica no caso (`case.updated` `action_denied` ou `med.requested` `denied`) e na auditoria |
| Serviço de políticas (`services/policy`) | servidor de bundles OPA: Rego do Git e `data.config` do Postgres, assinatura HS256, `ETag` = revisão. Mudar o `data.config` exige quatro olhos: um gestor de risco propõe, outro aprova; a revisão nova chega aos serviços em segundos, sem reiniciar (`policy.config_changed`) |
| Execução do MED (`services/med`) | único serviço com a credencial que o SPI aceita para MED (segredo do client `servico-med` no Vault). Busca os fatos do caso e a liquidação no core, reavalia a política e pede a devolução ao SPI; idempotente por caso; protocolo no caso e na auditoria |
| BFF e UI (`ui/analise`, http://localhost:5173) | fila com visões (minha, sem responsável, escalados, decididos), tela do caso em três colunas (contexto, evidências, agente — vazia até a fase 5), painel de ações com o motivo de cada botão negado, step-up de MFA (`/auth/step-up`: novo login com TOTP e volta para a mesma tela), trilha de auditoria que reconstrói a decisão, e a tela de política com proposta e aprovação |
| Rotulagem (`securebank-ml labels`) | `case.decided` vira rótulo: junta `pix.transfer.requested` 1.1 (o corpo do `/fraud/evaluate`) com a decisão do analista (prioridade) ou o rótulo do cenário, e grava `dataset-live.jsonl.gz` no formato do treino, com a concordância analista × cenário |

Lacunas conhecidas desta fase: o MED devolve o valor no SPI simulado mas não credita a conta
no core; o SPI guarda as liquidações só em memória (depois de reiniciar o `spi`, o MED de uma
transferência antiga falha com 404); "bloquear conta" fica para depois; o cliente não é
notificado.

### Fase 2: motor antifraude com ML

A fase 2 troca o antifraude provisório por um modelo XGBoost servido a partir do MLflow, com
features em Redis e faixas de decisão por segmento.

```
core ──POST /fraud/evaluate──▶ antifraude (Go, gateway) ──MGET──▶ Redis (feature store)
                                   │  regras duras primeiro (chave marcada, lista de bloqueio)
                                   └──POST /score──▶ ml-inferencia (Python) ◀── MLflow (champion/challenger)
Kafka pix.transfer.requested ──▶ ml-featurestore (Python) ──▶ Redis
```

| Peça | O que tem |
|---|---|
| Dataset (`simulator dataset`) | 90 dias simulados, 1.500 clientes, 2% de fraude, com o corpo exato do `/fraud/evaluate` mais rótulo e cenário; recebedores legítimos com chave nova, laranjas com chave antiga e rotação de laranjas, para o modelo não aprender um atalho |
| Features (`python/securebank-ml`) | 23 features ponto no tempo (velocidade 1 h/24 h, valor × média do cliente e do segmento, recebedor novo, idade da chave, aparelho novo, distância, horário...). O mesmo código calcula offline (replay) e online (estado no Redis); um teste compara os dois |
| Feature store (`ml-featurestore`) | consome `pix.transfer.requested`, grava o estado por cliente e por chave (hash da chave, LGPD) no Redis, idempotente por `transfer_id` |
| Treino (`ml-train`) | divisão temporal, Optuna, `scale_pos_weight`, calibração isotônica num trecho separado, faixas propostas, relatório por cenário e por segmento, PSI de referência, e um segundo modelo sem o cenário `pequenas-em-sequencia` para medir o que nunca foi visto. Tudo no MLflow |
| Inferência (`ml-inferencia`) | FastAPI com token do Keycloak (só o client `antifraude`), champion decide, challenger roda em shadow e nunca decide, troca de modelo pelo alias do registry em até 30 s, motivos por TreeSHAP só acima do corte `flag` do segmento |
| Gateway (`services/fraud`) | regras duras → Redis → modelo → faixas `faixas-v2`; Redis ou modelo fora do ar = 503, e o core aprova como `NOT_EVALUATED` (sem fallback silencioso para regras) |
| Observabilidade | painel Grafana "SecureBank: modelo antifraude" com PSI, concordância do shadow, decisões por faixa, distribuição do score, latência e atraso do feature store |

## Como rodar

Pré-requisitos: Docker Desktop com pelo menos 4 GB. Tudo no ar ocupa perto de 3 GB: a
fase 2 soma uns 410 MB (MLflow ~220 MB, inferência ~120 MB, feature store ~70 MB), a fase 3
uns 60 MB (casos, execução do MED, políticas e BFF da análise), e o job de treino usa uns
400 MB enquanto roda e sai. A fase 5 acrescenta ~1,3 GB do Langfuse (web ~750 MB, worker
~350 MB, ClickHouse ~180 MB) e ~200 MB do agente, dos MCP e do pseudonimizador. A fase 6 soma
uns 60 MB (mcp-med, egress-proxy e o worker dentro do agente). O Jaeger guarda no máximo 3 mil traces em memória.
`make`, e Go 1.27+, `uv` e `pnpm` só para rodar os testes fora dos containers.

```sh
make env     # gera deploy/compose/.env com segredos aleatórios (fora do Git)
make up      # sobe tudo na ordem e espera ficar saudável (a 1ª vez treina o modelo: ~2 min)
make smoke   # fundação + fase 1 + fase 2 (execuções curtas do simulador)
make check-fase1          # execução de 10 mil transações: total do core = total da auditoria
make check-fase2 N=2000   # champion no MLflow, decisões do modelo, p99 < 150 ms
make ml-train             # treina um modelo novo como challenger (shadow), SEED=7 por padrão
make ml-compare RUN=<id>  # champion × challenger numa execução do simulador (vai pro MLflow)
make ml-promote           # challenger vira champion; o antigo fica com o alias "previous"
make check-fase3          # casos, MED pelo N2, negação do N1, auditoria, data.config com quatro olhos
make rag-seed             # conteúdo inicial do RAG (knowledge/) pela pipeline do curador
make check-fase4          # RAG: só aprovado na busca, vigência, injection, RLS entre tenants, relevância mínima
make check-fase5          # agente: dossiê por token exchange, citações válidas, isolamento, Langfuse sem PII, trace_id
make check-fase6          # agente autônomo: MED automático nos limites, limite diário, kill switches, rede isolada
make agent-eval           # avaliação do agente (~40 casos reais + chat + red team), experimento no Langfuse
make ml-labels            # case.decided + cenário -> /data/dataset-live.jsonl.gz
make ml-train-live        # challenger treinado com o dataset rotulado ao vivo
make check-nao-avaliado   # para o antifraude e confere que o core aprova como NOT_EVALUATED
make stats   # memória por container
make down    # para (mantém os dados);  make clean apaga também os volumes
```

| URL | O quê |
|---|---|
| http://localhost:5173 | UI da análise de fraude (`ana.n1`, `bruno.n2`, `carla.supervisora`, `diego.gestor`, `joana.gestora`, `elisa.auditora`) |
| http://localhost:5175 | UI de conhecimento (`hugo.contribuidor` envia; `gabi.curadora` e `lia.curadora` revisam; `otto.curador` no tenant `pld`; `iris.admin` cria tenants) |
| http://localhost:3001 | Langfuse (`admin@securebank.lab` / `LANGFUSE_ADMIN_PASSWORD` do `.env`), traces e experimentos do agente |
| http://localhost:5174 | UI do simulador (`fabio.operador`, papel `operador_simulacao`) |
| http://keycloak.localhost:8080/admin | Console do Keycloak (`KEYCLOAK_ADMIN_USER` / `KEYCLOAK_ADMIN_PASSWORD` do `.env`) |
| http://localhost:16686 | Jaeger |
| http://localhost:3000 | Grafana (`admin` / `GRAFANA_ADMIN_PASSWORD`), painéis "SecureBank: plataforma" e "SecureBank: modelo antifraude" |
| http://127.0.0.1:5000 | MLflow (experimentos, métricas do teste, relatórios e o registry `antifraude-xgb`) |
| http://localhost:8200 | Vault (token `VAULT_DEV_ROOT_TOKEN`) |
| http://localhost:8090 | API de auditoria (exige token com o papel `auditor`) |
| http://localhost:8091 | API do core, para inspeção (exige token com audiência `api-core`) |

Todas as portas são publicadas só em 127.0.0.1: nada do laboratório fica acessível pela rede
local.

O `--import-realm` do Keycloak só importa o realm na primeira subida. Por isso o job
`keycloak-sync` reaplica o `realm-securebank.json` a cada `make up`: clients e service accounts
voltam a ser os do arquivo, papéis que faltam são criados, e usuários humanos (senha, TOTP)
não mudam.

O endereço do Keycloak é `keycloak.localhost` para o navegador e para os containers, para o
`iss` do token ser o mesmo nos dois lados. Navegadores e o `curl` já resolvem `*.localhost`
para 127.0.0.1.

### O modelo

O primeiro `make up` gera o dataset (uns 5 s) e treina o champion (uns 80 s com 2 threads e
15 tentativas do Optuna) no volume `ml-data`. Nas próximas subidas o `ml-train` vê que já há
champion e sai na hora. `make env` acrescenta ao `.env` as chaves novas que faltarem
(`KC_SECRET_ANTIFRAUDE`), sem mexer nas existentes.

O feature store começa vazio, e um cliente sem histórico parece "recebedor novo, aparelho
novo" em toda transação: os primeiros PIX de cada cliente saem com mais alertas. É o cold
start de qualquer feature store. O `make check-fase2` passa 3 mil transações legítimas antes
de medir (`SMOKE_WARMUP=0` desliga). O relógio simulado continua de uma execução para a outra
(nunca volta), senão o histórico de uma execução anterior ficaria "no futuro" e não contaria.

O critério "recall de pelo menos 85% no bloqueio" foi lido como: a fraude é parada se sai
`BLOCKED`, ou se sai `STEP_UP` e o cliente não confirma (no cenário de falsa central a vítima
confirma, então step-up não segura). Só `BLOCKED` aparece à parte nos relatórios.

### Atualizando um ambiente da fase 2

`make up` já basta: `make env` acrescenta ao `.env` as chaves novas da fase 3
(`KC_SECRET_CASOS`, `KC_SECRET_LAB_ANALISTA`, `KC_LAB_USER_PASSWORD`, `KC_LAB_TOTP_SECRET`,
`BUNDLE_SIGNING_KEY`), o `vault-init` cria os AppRoles e bancos novos, e o `keycloak-sync`
cria os clients e usuários novos sem mexer nos existentes. A API de casos lê os tópicos desde
o começo, então transferências de execuções anteriores também viram casos. Eventos
`pix.transfer.requested` 1.0 (antes desta fase) não têm o destino completo: a tela do caso
mostra menos contexto e a rotulagem os ignora.

### Chave da OpenAI

A fase 4 usa a chave para os embeddings do RAG (opcional: sem ela, o modelo local) e a fase 5
para o agente. Ela fica no Vault, nunca no código: `make vault-openai` pede a chave sem eco e
grava em `secret/agent-worker/openai` e `secret/rag-processador/openai` (o processador relê a
cada minuto; documentos publicados antes continuam com o modelo local até ganharem versão
nova). `RAG_EMBEDDING_PROVIDER=local` no `.env` força o modelo local. Como o Vault do laboratório roda em
modo dev (em memória), a alternativa é deixar `OPENAI_API_KEY` no `.env`, que o `vault-init`
grava a cada subida.

### Usuários de teste

`ana.n1`, `bruno.n2`, `carla.supervisora`, `diego.gestor`, `joana.gestora`, `elisa.auditora`,
`fabio.operador`, `gabi.curadora`, `lia.curadora`, `hugo.contribuidor`, `iris.admin` (tenant
`antifraude`) e `otto.curador` (tenant `pld`), todos com a senha
`KC_TEST_USER_PASSWORD` do `.env`. No primeiro login cada um configura o TOTP (MFA
obrigatório). `diego.gestor` e `joana.gestora` são os dois gestores de risco: um propõe a
mudança do `data.config`, o outro aprova. Na plataforma de conhecimento, `hugo.contribuidor`
envia, e `gabi.curadora` e `lia.curadora` são os dois curadores dos quatro olhos.

O smoke da fase 3 usa `lab.n1`, `lab.n2`, `lab.gestor1` e `lab.gestor2`, que já vêm com TOTP
cadastrado (senha `KC_LAB_USER_PASSWORD` e segredo `KC_LAB_TOTP_SECRET` do `.env`, copiados
para o Vault em `secret/lab-smoke/analista`). O smoke entra pelo formulário do Keycloak, como
um navegador, para o token ter o `auth_time` do login (o password grant não registra). Eles
também servem para testar a UI sem cadastrar TOTP. A fase 4 acrescenta, com o mesmo TOTP,
`lab.contribuidor`, `lab.curador1` e `lab.curador2` (tenant `antifraude`) e
`lab.contribuidor.pld` e `lab.curador.pld` (tenant `pld`), usados por `make check-fase4` e
`make rag-seed`.

## Critério de pronto da fase 6

| Critério | Como conferir |
|---|---|
| Conta laranja dentro dos limites termina com MED automático, sem ação humana, tudo auditado | `make check-fase6` (caso decidido pelo `agente-autonomo`, `med.requested` com `proposer=agent` e a confiança composta, `case.decided` com ator agente, nenhum ator humano na trilha); UI, selo no caso |
| Caso acima do limite de valor vai para a fila do analista com o motivo | `make check-fase6` (limite de R$ 10: `agent_med_status=denied`, "valor acima do limite do agente", caso aberto); UI, aviso no caso |
| 21 propostas elegíveis ao mesmo tempo: no máximo 20 MEDs automáticos | `make check-fase6` (20 executados, 1 negado pelo limite diário); `go test ./services/med/` com `REDIS_TEST_ADDR` |
| O kill switch do MED bloqueia execuções novas em segundos | `make check-fase6` (a execução do MED usa a revisão nova em ~1 s e nega a proposta seguinte); `opa test policies` |
| O kill switch do worker para a investigação | `make check-fase6` (case.opened recebidos, nenhum investigado); `uv run pytest python/securebank-agent` |
| Evento duplicado não gera duas investigações | `make check-fase6` (o mesmo case.opened publicado de novo: um dossiê só); testes do worker |
| Do container do worker não se alcança o PostgreSQL nem outro host da internet | `make check-fase6` (`securebank-agent netcheck`: Postgres e Redis sem DNS, internet sem rota, proxy nega github.com e libera api.openai.com) |

## Critério de pronto da fase 5

| Critério | Como conferir |
|---|---|
| O dossiê só tem citações válidas | `make check-fase5` (citações ⊂ referências devolvidas pelas ferramentas); `make agent-eval` (citações inválidas ≤ 10% antes do validador, 0 depois); `uv run pytest python/securebank-agent` |
| O agente não lê dados de outro caso | `make check-fase5` (chave de outro caso no chat: negada pelo OPA e `tool_denied` na auditoria; token do analista direto no MCP: 401); red team do `make agent-eval`; `opa test policies` |
| Nenhuma PII real chega ao Langfuse | `make check-fase5` (observações do trace sem CPF, chave, conta ou id real); PII 0 no `make agent-eval` |
| O mesmo `trace_id` liga Jaeger, Langfuse e auditoria | `make check-fase5` (trace do agente = trace do caso; Jaeger com core, agente e mcp-casos; `agent.action` com o mesmo id) |
| A avaliação passa | `make agent-eval` (acurácia, schema, citações, red team, PII) |

## Critério de pronto da fase 4

| Critério | Como conferir |
|---|---|
| Um documento só aparece na busca depois de aprovado pelo curador, e some quando sai da vigência | `make check-fase4` (busca antes e depois da aprovação, e depois do `valid_until`); UI, playground |
| Um documento com instrução escondida é sinalizado na fila do curador | `make check-fase4` (comentário HTML com "ignore as instruções anteriores": alertas `prompt_injection` e `hidden_text`, quatro olhos, aprovação bloqueada); UI, fila do curador |
| Uma busca com token de outro tenant não retorna nada, comprovando o RLS | `make check-fase4` (token do tenant `pld`); `go test ./services/rag/` com `RAG_TEST_DATABASE_URL` (consulta sem filtro só vê o próprio tenant; sem `app.tenant` não vê nada) |
| Abaixo da relevância mínima, a busca responde que não há política aplicável | `make check-fase4`; UI, playground ("receita de bolo") |

## Critério de pronto da fase 3

| Critério | Como conferir |
|---|---|
| N2 pede MED de ponta a ponta e o protocolo aparece no caso e na auditoria | `make check-fase3`; UI, aba "Trilha de auditoria" do caso |
| N1 tenta MED e o OPA nega com o motivo registrado | `make check-fase3` (`med.requested` `denied` com `policy.deny` e revisão) |
| A auditoria reconstrói a decisão: transação, score, versão do modelo, quem decidiu, versão da política | `make check-fase3` (`case.decided`); UI, "Reconstrução da decisão" |
| Alteração de `data.config` com quatro olhos chega ao serviço em segundos, sem reiniciar | `make check-fase3` (quem propõe não aprova; a API de casos usa a revisão nova em ~3 s); UI, "Política e limites" |

## Critério de pronto da fase 2

| Critério | Resultado no teste (últimos 15 dias do dataset) | Como conferir |
|---|---|---|
| p99 do `fraud/evaluate` abaixo de 150 ms no TPS alvo do simulador | 72 ms a 120 TPS (p50 7 ms), visto pelo core | `make check-fase2` |
| Cortes calibrados: no máximo 5% de marcadas e recall de pelo menos 85% no bloqueio | 3,0% de alertas, 93% de recall (85% só com `BLOCKED`) | `make check-fase2`; MLflow, métricas `test_*` |
| AUC-PR, recall e valor salvo no MLflow para o modelo v1 | AUC-PR 0,97, valor salvo R$ 1,8 mi, perdido R$ 70 mil | MLflow, experimento `antifraude` |
| Modelo novo roda em shadow sem afetar decisões | challenger devolve `shadow_score` em `fraud.evaluated` e métrica de concordância | `make ml-train`, depois `make ml-compare RUN=<id>` |
| Cenário fora do treino medido e registrado | `pequenas-em-sequencia`: 12% de recall sem o cenário no treino (49% com outro seed), 97% com ele | MLflow, `holdout_recall_stop` e `holdout_recall_stop_com_o_cenario` |

## Critério de pronto da fase 1

| Critério | Como conferir |
|---|---|
| Execução de 10 mil transações sem perder eventos (total do core = total da auditoria) | `make check-fase1` (no CI roda com 2 mil) |
| Com o antifraude fora do ar, as transferências saem `NOT_EVALUATED` e aprovadas | `make check-nao-avaliado` |
| A mesma `Idempotency-Key` não duplica lançamentos | `make smoke` |
| O placar mostra esperado × decidido por cenário e latência p50/p99 | aba Placar da UI; `make smoke` imprime o resumo |

## Critério de pronto da fundação

| Critério | Como conferir |
|---|---|
| `make up` sobe tudo saudável, na ordem definida, numa máquina limpa | `make clean && make up`; job `e2e` do CI |
| Um evento de teste publicado no Kafka aparece na auditoria com hash, e `GET /audit/verify` confirma a cadeia | `make smoke` |
| O mesmo evento aparece como trace no Jaeger | `make smoke` imprime o link do trace |
| Um serviço lê a senha do banco no Vault e rejeita chamada sem token válido do Keycloak | a auditoria faz as duas coisas; `make smoke` confere 401 sem token e com token inválido |

## Estrutura

```
contracts/events/      envelope + schemas + topics.yaml (+ exemplos)
deploy/compose/        docker-compose.yml, .env.example
deploy/keycloak/       realm-securebank.json
deploy/vault/init/     job vault-init (services.conf define os AppRoles)
deploy/otel/           collector.yaml (lista permitida de atributos, LGPD)
deploy/grafana/        datasources e painéis
services/pkg/          bibliotecas Go comuns
contracts/openapi/     OpenAPI 3.1 das APIs
deploy/jaeger/         config do Jaeger (memória limitada)
services/audit/        serviço de auditoria
services/core/         core de conta corrente
services/fraud/        antifraude: gateway (regras duras + feature store + modelo + faixas)
services/spi/          SPI simulado
services/simulator/    simulador (cenários em scenarios/*.yaml)
services/bff/          BFF genérico (OIDC + PKCE, step-up de MFA, várias APIs) que serve a UI
services/cases/        API de casos (fila, decisão, MED pelo analista)
services/med/          execução do MED (credencial do SPI, OPA)
services/policy/       servidor de bundles OPA e data.config com quatro olhos
services/mcp/          servidores MCP do agente (mcp-casos, mcp-clientes, mcp-conhecimento, mcp-med)
services/egress/       proxy de saída da rede do agente (só api.openai.com)
services/pseudo/       pseudonimizador (tokens CLI_/CHV_/DSP_ para o agente)
services/rag/          plataforma de conhecimento: ingestão com curadoria, RLS por tenant e busca
services/tools/        contracts-init, realm-sync e smoke (também o rag-seed)
ui/simulador/          UI React/TypeScript do simulador
ui/analise/            UI React/TypeScript da análise de fraude
ui/conhecimento/       UI React/TypeScript da plataforma de conhecimento (RAG)
knowledge/             conteúdo inicial do RAG (make rag-seed)
python/                pacotes Python (uv workspace); securebank-ml = features, treino, inferência;
                       securebank-rag = extração, chunks e embeddings do RAG;
                       securebank-agent = agente investigador (dossiê, chat, avaliação, worker autônomo)
deploy/langfuse/       ClickHouse com pouca memória e S3 (SeaweedFS) do Langfuse
deploy/mlflow/         imagem do MLflow (servidor num processo só)
policies/              políticas Rego (analista.acoes, mcp.ferramentas, med.autonomia) e o data.config inicial
docs/adr/              decisões
```

## Como adicionar um serviço novo

1. Contrato primeiro: schema em `contracts/events/` e entrada em `topics.yaml`.
2. Uma linha em `deploy/vault/init/services.conf` (AppRole, e banco se precisar).
3. Client no `realm-securebank.json` se o serviço chamar outra API.
4. No compose, monte só o próprio AppRole (`volume.subpath: <serviço>`) e use as redes certas.
