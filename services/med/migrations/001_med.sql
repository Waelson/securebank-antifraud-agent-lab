-- Serviço de execução do MED (fase 3). Job med-migrate (usuário dono); o serviço roda com med_app.
CREATE TABLE med_requests (
    med_request_id uuid        PRIMARY KEY,
    case_id        uuid        NOT NULL,
    transfer_id    uuid        NOT NULL,
    e2e_id         text,
    amount_cents   bigint,
    proposer       text        NOT NULL CHECK (proposer IN ('analyst', 'agent')),
    requested_by   text        NOT NULL,
    status         text        NOT NULL CHECK (status IN ('executed', 'denied', 'failed')),
    protocol       text,
    error          text,
    policy_revision text       NOT NULL,
    deny           jsonb       NOT NULL DEFAULT '[]',
    input          jsonb       NOT NULL,
    justification  text,
    created_at     timestamptz NOT NULL DEFAULT now()
);
-- No máximo um MED executado por caso (idempotência do lado do SecureBank).
CREATE UNIQUE INDEX med_requests_one_executed ON med_requests (case_id) WHERE status = 'executed';
CREATE INDEX med_requests_case_idx ON med_requests (case_id, created_at DESC);

CREATE TABLE outbox (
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
CREATE INDEX outbox_pending_idx ON outbox (id) WHERE published_at IS NULL;

GRANT SELECT, INSERT ON med_requests TO med_app;
GRANT SELECT, INSERT, UPDATE ON outbox TO med_app;
GRANT USAGE ON SEQUENCE outbox_id_seq TO med_app;
