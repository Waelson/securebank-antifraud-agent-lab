# ADR 0004: envelope comum e JSON Schema no Confluent Schema Registry

**Status:** aceita (fundação)

- Todo evento tem o envelope `contracts/events/envelope.schema.json`. Além dos campos do
  documento de arquitetura, o envelope tem `actor` opcional (`type`, `id`, `acting_for`,
  `version`), para que a auditoria nunca confunda ação de agente com ação de humano.
- O envelope é registrado no subject `envelope`. Cada tópico registra `<tópico>-value` com
  `allOf: [envelope, data do evento]` e uma referência ao subject `envelope`.
- Compatibilidade BACKWARD por subject. O `contracts-init` falha a subida se um schema novo
  for incompatível: mudança incompatível pede um tópico novo (`.v2`).
- Validação no produtor e no consumidor, contra os schemas embutidos no binário (Go) ou lidos
  de `contracts/events` (Python). Os mesmos exemplos válidos e inválidos rodam nas duas linguagens.
- `traceparent` W3C vai nos headers da mensagem. A outbox guarda o traceparent junto com o
  evento, para o relay publicar sem perder o contexto.
- `KAFKA_AUTO_CREATE_TOPICS_ENABLE=false`: tópico só existe se estiver no catálogo.
