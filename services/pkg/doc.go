// Package pkg agrupa as bibliotecas comuns dos serviços Go do SecureBank Antifraude.
//
// Todo serviço nasce com:
//   - otelx: traces e métricas OTLP para o OTel Collector (Jaeger e Prometheus/Grafana);
//   - auth: validação local de JWT do Keycloak via JWKS (iss, aud, exp, roles);
//   - vaultx: login no Vault com AppRole e leitura de segredos do KV v2;
//   - dbx: pool do PostgreSQL com credenciais do Vault e spans de SQL;
//   - kafkax: envelope comum, produtor e consumidor com traceparent nos headers;
//   - outbox: gravação do evento na mesma transação do negócio e relay para o Kafka;
//   - opax: OPA embutido (biblioteca rego), resposta allow + deny[] + revisão.
package pkg
