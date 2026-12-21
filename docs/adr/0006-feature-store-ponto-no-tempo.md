# ADR 0006: feature store em Redis com o mesmo código offline e online

**Status:** aceita (fase 2)

- **Estado bruto, não feature pronta.** O Redis guarda, por cliente (`fs:c:<customer_id>`) e
  por chave PIX (`fs:p:<hash>`), listas curtas de eventos com o instante simulado (60
  transações e 120 recebedores por cliente, 300 transações por chave, janela de 8 dias). As
  features são calculadas na hora da avaliação, filtrando só o que veio estritamente antes de
  `requested_at`. Assim o mesmo `features.compute` serve ao treino (replay do dataset numa
  `MemoryStore`) e à produção (estado lido pelo gateway com um `MGET`), e não há como o treino
  ver o futuro. O teste `test_paridade.py` aplica o mesmo fluxo nos dois caminhos, com eventos
  duplicados e fora de ordem, e exige features iguais.
- **Quem escreve é o consumidor do Kafka.** O `ml-featurestore` lê `pix.transfer.requested`
  (grupo `feature-store`) e aplica com `WATCH/MULTI`, idempotente por `transfer_id`
  (`fs:seen:<id>`). O gateway só lê. Atraso do consumidor aparece na métrica
  `featurestore.lag`. A própria transação pode já estar no estado quando é avaliada (o outbox
  do core publica antes da decisão), mas o filtro "estritamente antes" a deixa de fora, como
  no replay.
- **Chave PIX com hash.** A chave vira `sha256(chave)[:32]` antes de ir para o Redis e para o
  modelo (LGPD). Go e Python têm um vetor de teste em comum.
- **Falha não vira regra.** Redis ou inferência fora do ar fazem o gateway responder 503, e o
  core aprova como `NOT_EVALUATED` (decisão da arquitetura). Só as regras duras (chave
  marcada no DICT, lista de bloqueio) decidem sem modelo, e saem com `model_version =
  "regras-duras"`.
- **Cold start e relógio.** O estado começa vazio, e os primeiros PIX de cada cliente parecem
  "recebedor novo, aparelho novo". O smoke da fase 2 aquece o feature store com tráfego
  legítimo antes de medir. O simulador continua o relógio simulado depois do último instante
  já enviado: se ele voltasse no tempo, o histórico de execuções anteriores ficaria "no
  futuro" e seria ignorado pelo filtro ponto no tempo.
- **Descartado:** Feast (mais um serviço e mais memória para um laboratório que cabe num
  notebook), features agregadas prontas no Redis (o treino precisaria de outro código para
  reproduzi-las, que é onde nasce o vazamento de dados futuros), ONNX dentro do Go (o p99 de
  72 ms com a inferência em Python ficou dentro do orçamento de 150 ms).
