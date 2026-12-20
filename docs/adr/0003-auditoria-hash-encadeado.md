# ADR 0003: auditoria própria com hash encadeado

**Status:** aceita (fundação)

- Tabela `audit_records` só de inclusão. O usuário do serviço (`audit_app`) só tem `SELECT` e
  `INSERT`. Um gatilho bloqueia `UPDATE`, `DELETE` e `TRUNCATE` até para o dono.
- `hash = SHA-256(prev_hash || "\n" || JSON canônico dos campos)`. O payload entra pelo
  SHA-256 dos bytes originais, guardados em `payload_raw`, porque o `jsonb` normaliza o JSON.
  Os tempos entram truncados em microssegundos, a precisão do PostgreSQL.
- As inclusões são serializadas com `pg_advisory_xact_lock`, então a ordem de `seq` é a ordem
  da cadeia. O `event_id` é único: evento repetido não gera registro novo.
- `GET /audit/verify` recalcula a cadeia e aponta o primeiro registro quebrado. O serviço
  também verifica a cadeia a cada `AUDIT_VERIFY_INTERVAL` e publica a métrica `audit.chain.ok`.
- Eventos que não passam no schema vão para `dlq.audit`, com o erro nos headers.

Limite conhecido: quem tem superusuário do banco consegue desligar o gatilho e reescrever a
cadeia inteira de forma consistente. Em produção, o último hash seria ancorado fora do banco
(por exemplo, publicado periodicamente em armazenamento WORM).
