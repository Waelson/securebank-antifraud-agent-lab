-- API de casos (fase 3). Job casos-migrate (usuário dono); o serviço roda com casos_app.

-- Projeção das transferências a partir de pix.transfer.requested e pix.transfer.decided
-- (os dois podem chegar em qualquer ordem: upsert por transfer_id). Serve a linha do
-- tempo do cliente, o recebedor e o grafo de relacionamentos da tela do caso.
CREATE TABLE transfers (
    transfer_id          uuid PRIMARY KEY,
    customer_id          uuid,
    account_id           uuid,
    segment              text,
    amount_cents         bigint,
    dest_pix_key         text,
    dest_key_type        text,
    dest_ispb            text,
    dest_holder_type     text,
    dest_key_created_at  timestamptz,
    dest_flagged         boolean,
    device_id            text,
    account_created_at   timestamptz,
    requested_at         timestamptz,
    simulation_run_id    text,
    decision             text,
    final_status         text,
    score                double precision,
    model_version        text,
    fraud_policy_version text,
    reasons              jsonb,
    rules_hit            jsonb,
    step_up_result       text,
    decided_at           timestamptz,
    trace_id             text,
    seen_at              timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX transfers_customer_idx ON transfers (customer_id, requested_at DESC);
CREATE INDEX transfers_dest_idx     ON transfers (dest_pix_key, requested_at DESC);
CREATE INDEX transfers_device_idx   ON transfers (device_id) WHERE device_id IS NOT NULL;

CREATE TABLE cases (
    case_id              uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    case_seq             bigserial   UNIQUE,
    transfer_id          uuid        NOT NULL UNIQUE,
    customer_id          uuid        NOT NULL,
    segment              text        NOT NULL,
    amount_cents         bigint      NOT NULL,
    decision             text        NOT NULL,
    final_status         text        NOT NULL,
    score                double precision,
    model_version        text,
    fraud_policy_version text,
    priority             double precision NOT NULL,
    status               text        NOT NULL DEFAULT 'open'
                                     CHECK (status IN ('open', 'assigned', 'escalated', 'decided')),
    assignee             text,
    outcome              text        CHECK (outcome IN ('fraud', 'legitimate')),
    typology             text,
    justification        text,
    decided_by           text,
    decided_at           timestamptz,
    policy_revision      text,        -- bundle analista.acoes que permitiu a decisão
    med_status           text        CHECK (med_status IN ('executed', 'denied', 'failed')),
    med_protocol         text,
    trace_id             text,
    opened_at            timestamptz NOT NULL DEFAULT now(),
    sla_due_at           timestamptz NOT NULL,
    updated_at           timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX cases_queue_idx    ON cases (priority DESC) WHERE status <> 'decided';
CREATE INDEX cases_assignee_idx ON cases (assignee) WHERE assignee IS NOT NULL;
CREATE INDEX cases_decided_idx  ON cases (decided_at DESC) WHERE status = 'decided';

-- Histórico do caso para a tela (a trilha oficial é a auditoria central).
CREATE TABLE case_events (
    id         bigserial   PRIMARY KEY,
    case_id    uuid        NOT NULL REFERENCES cases (case_id),
    action     text        NOT NULL,
    actor      text        NOT NULL,
    detail     jsonb       NOT NULL DEFAULT '{}',
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX case_events_case_idx ON case_events (case_id, id);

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

GRANT SELECT, INSERT, UPDATE ON transfers, cases, outbox TO casos_app;
GRANT SELECT, INSERT ON case_events TO casos_app;
GRANT USAGE ON SEQUENCE cases_case_seq_seq, case_events_id_seq, outbox_id_seq TO casos_app;
