# ADR 0010: RAG multi-tenant com RLS, curador no caminho e embeddings trocáveis

**Status:** aceita (fase 4)

- **Isolamento no banco, não só na aplicação.** Cada tabela com conteúdo (documentos, versões,
  quarentena, alertas, aprovações, linha do tempo, chunks, log de buscas) tem a coluna `tenant`
  e uma política de RLS `tenant = app_tenant()` com `FORCE ROW LEVEL SECURITY`. A API abre toda
  transação com `set_config('app.tenant', <claim tenant do token>, true)`; o usuário `rag_app`
  não é dono das tabelas e não tem `BYPASSRLS`. As consultas também filtram por tenant, mas se
  um filtro for esquecido o banco não devolve nada de outro tenant, e sem `app.tenant` não
  devolve nada. O teste `TestRLS` prova isso contra um PostgreSQL de verdade. O tenant nunca
  vem do corpo da requisição. Um banco único com RLS foi escolhido no lugar de um banco ou
  schema por tenant porque cabe no laboratório e mostra o mecanismo; com muitos tenants ou
  exigência de chave de criptografia por tenant, schema/banco por tenant seria o próximo passo.
- **Pipeline assíncrona com jobs sem conteúdo.** O upload só grava a versão e o arquivo na
  quarentena e responde 202. Um worker dentro da `rag-api` pega os jobs (`process`, `publish`)
  com `FOR UPDATE SKIP LOCKED` e "aluguel" de 2 minutos; a tabela de jobs não tem RLS e só
  guarda `version_id` e `tenant`, para o worker abrir a transação do tenant certo. Falhas são
  repetidas com espera crescente; depois da última, o upload vira rejeição automática e a
  publicação vira `publish_failed` (o curador pode repetir).
- **Segurança antes do curador, curador antes do índice.** Validação pelo tipo real (bytes),
  recusa de macros e conteúdo ativo, assinatura de antivírus, extração, varredura de PII (com
  mascaramento antes de chunks e embeddings) e de prompt injection/texto oculto. O curador vê
  o texto já mascarado, os chunks e os alertas, e precisa resolver cada alerta com nota antes
  de aprovar. Quem enviou não aprova. Coleções críticas e versões com alerta alto exigem dois
  curadores. Os embeddings só são calculados depois da aprovação final.
- **Regras de curadoria em Go, não no OPA.** Diferente da análise (fase 3), as regras daqui são
  poucas, fixas e não têm parâmetros de negócio que um gestor ajuste; ficaram no código, com o
  motivo do bloqueio devolvido pela API (`approval_blocked`). Se surgirem limites configuráveis
  (por exemplo, quatro olhos por classificação), elas migram para um pacote Rego no mesmo
  servidor de bundles.
- **Embeddings trocáveis, modelo gravado em cada chunk.** O processador Python usa a OpenAI
  (`text-embedding-3-small`, 1536 dimensões) quando há chave no Vault e, caso contrário, um
  modelo local determinístico (`local/hash-ngram-v1`, também 1536). Documentos `restrito`
  sempre usam o local: o texto nunca sai para a OpenAI. Cada chunk guarda o nome do modelo; a
  busca vetoriza a pergunta com cada modelo em uso no tenant, aplica a relevância mínima de
  cada um (as escalas de cosseno são diferentes) e ordena pela margem acima do mínimo.
- **Versões, vigência e rollback.** Uma versão publicada substitui a anterior
  (`superseded`); o rollback reativa uma versão anterior que já tem embeddings e arquiva a
  atual; encerrar a vigência tira a versão da busca na hora. A busca só considera chunks
  ativos com `valid_from <= now() < valid_until`, então o fim da vigência vale sem job.
- **A busca devolve dados, não instruções.** Cada resultado traz `citation`
  (`documento@vN#chunk`), a marca `precedent` nos resumos de tipologia e um aviso de que o
  texto é dado não confiável. Cada busca vira `rag.search_performed` (pergunta mascarada e com
  hash, IDs e versões dos chunks, `case_id`) e cada mudança de versão vira
  `rag.document_changed` (hashes, aprovadores, digest dos chunks), ambos pela outbox.
