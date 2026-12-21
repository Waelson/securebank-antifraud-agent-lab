-- Outbox (services/pkg/outbox): policy.config_changed sai na mesma transação da mudança.
CREATE TABLE IF NOT EXISTS outbox (
    id           bigserial PRIMARY KEY,
    event_id     uuid        NOT NULL UNIQUE,
    topic        text        NOT NULL,
    partition_key text       NOT NULL,
    payload      jsonb       NOT NULL,
    traceparent  text,
    created_at   timestamptz NOT NULL DEFAULT now(),
    published_at timestamptz,
    attempts     int         NOT NULL DEFAULT 0,
    last_error   text
);
CREATE INDEX IF NOT EXISTS outbox_pending_idx ON outbox (id) WHERE published_at IS NULL;
GRANT SELECT, INSERT, UPDATE ON outbox TO politicas_app;
GRANT USAGE ON SEQUENCE outbox_id_seq TO politicas_app;
