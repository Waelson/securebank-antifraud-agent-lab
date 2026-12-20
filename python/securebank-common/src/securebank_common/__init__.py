"""Pacote comum dos serviços Python do SecureBank Antifraude.

- ``otel``: traces e métricas OTLP para o OTel Collector, com propagação W3C;
- ``vault``: login no Vault com AppRole e leitura do KV v2;
- ``envelope``: envelope comum dos eventos, validação contra o JSON Schema e leitura
  do traceparent dos headers do Kafka.
"""

from .envelope import Actor, Envelope, EnvelopeError, context_from_headers, headers_with_traceparent

__all__ = ["Actor", "Envelope", "EnvelopeError", "context_from_headers", "headers_with_traceparent"]
