-- Core de conta corrente: clientes, contas, chaves PIX, DICT simulado, transferências,
-- razão de dupla entrada (só de inclusão), idempotência e outbox.
-- Executada pelo job core-migrate com o dono (core_owner). O serviço roda com core_app.

CREATE TABLE customers (
    customer_id  uuid        PRIMARY KEY,
    display_name text        NOT NULL,             -- nome sintético
    segment      text        NOT NULL CHECK (segment IN ('varejo', 'alta_renda', 'pj')),
    created_at   timestamptz NOT NULL DEFAULT now()
);

-- kind=customer: conta de cliente; kind=clearing: conta de liquidação no SPI (contrapartida
-- dos PIX Out). A soma dos débitos é sempre igual à soma dos créditos no razão.
CREATE TABLE accounts (
    account_id            uuid        PRIMARY KEY,
    customer_id           uuid        REFERENCES customers,
    kind                  text        NOT NULL DEFAULT 'customer' CHECK (kind IN ('customer', 'clearing')),
    status                text        NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'blocked')),
    balance_cents         bigint      NOT NULL DEFAULT 0,
    reserved_cents        bigint      NOT NULL DEFAULT 0 CHECK (reserved_cents >= 0),
    daily_pix_limit_cents bigint      NOT NULL DEFAULT 0 CHECK (daily_pix_limit_cents >= 0),
    created_at            timestamptz NOT NULL DEFAULT now(),
    CHECK (kind = 'clearing' OR (customer_id IS NOT NULL AND balance_cents >= 0 AND reserved_cents <= balance_cents))
);
CREATE INDEX accounts_customer_idx ON accounts (customer_id);

INSERT INTO accounts (account_id, kind) VALUES ('00000000-0000-0000-0000-00000000c1ea', 'clearing');

-- Chaves PIX dos nossos clientes.
CREATE TABLE pix_keys (
    pix_key    text        PRIMARY KEY,
    account_id uuid        NOT NULL REFERENCES accounts,
    created_at timestamptz NOT NULL DEFAULT now()
);

-- DICT simulado: chaves de recebedores em outras instituições.
CREATE TABLE pix_directory (
    pix_key        text        PRIMARY KEY,
    key_type       text        NOT NULL CHECK (key_type IN ('cpf', 'cnpj', 'phone', 'email', 'evp')),
    holder_name    text        NOT NULL,
    holder_type    text        NOT NULL DEFAULT 'pf' CHECK (holder_type IN ('pf', 'pj')),
    ispb           char(8)     NOT NULL,
    key_created_at timestamptz NOT NULL DEFAULT now(),
    flagged        boolean     NOT NULL DEFAULT false   -- marcação MED/DICT simulada
);

-- Uso do limite diário de PIX (dia no fuso de São Paulo).
CREATE TABLE daily_usage (
    account_id uuid   NOT NULL REFERENCES accounts,
    day        date   NOT NULL,
    used_cents bigint NOT NULL DEFAULT 0 CHECK (used_cents >= 0),
    PRIMARY KEY (account_id, day)
);

CREATE TABLE transfers (
    transfer_id          uuid        PRIMARY KEY,
    client_id            text        NOT NULL,          -- azp do token que pediu
    source_account_id    uuid        NOT NULL REFERENCES accounts,
    customer_id          uuid        NOT NULL REFERENCES customers,
    segment              text        NOT NULL,
    destination_pix_key  text        NOT NULL,
    destination_ispb     char(8)     NOT NULL,
    amount_cents         bigint      NOT NULL CHECK (amount_cents > 0),
    description          text,
    device_id            text,
    geo                  jsonb,
    status               text        NOT NULL CHECK (status IN ('PENDING_EVALUATION', 'PENDING_STEP_UP', 'COMPLETED', 'REJECTED')),
    decision             text        CHECK (decision IN ('APPROVED', 'APPROVED_FLAGGED', 'STEP_UP', 'BLOCKED', 'NOT_EVALUATED')),
    score                double precision,
    reasons              jsonb       NOT NULL DEFAULT '[]',
    rules_hit            jsonb       NOT NULL DEFAULT '[]',
    model_version        text,
    policy_version       text,
    not_evaluated_reason text,
    fraud_latency_ms     double precision,
    step_up_result       text,
    step_up_expires_at   timestamptz,
    rejection_reason     text,
    settlement_status    text        CHECK (settlement_status IN ('PENDING', 'SETTLED', 'RETURNED')),
    settlement_attempts  int         NOT NULL DEFAULT 0,
    e2e_id               text,
    simulation_run_id    uuid,
    scenario_id          text,
    trace_id             text        NOT NULL,
    traceparent          text,                          -- contexto do pedido original, para o step-up e os workers
    requested_at         timestamptz NOT NULL,
    created_at           timestamptz NOT NULL DEFAULT now(),
    decided_at           timestamptz
);
CREATE INDEX transfers_run_idx        ON transfers (simulation_run_id) WHERE simulation_run_id IS NOT NULL;
CREATE INDEX transfers_account_idx    ON transfers (source_account_id, created_at);
CREATE INDEX transfers_step_up_idx    ON transfers (step_up_expires_at) WHERE status = 'PENDING_STEP_UP';
CREATE INDEX transfers_pending_idx    ON transfers (created_at) WHERE status = 'PENDING_EVALUATION';
CREATE INDEX transfers_settlement_idx ON transfers (decided_at) WHERE settlement_status = 'PENDING';

-- Razão contábil de dupla entrada, só de inclusão.
CREATE TABLE ledger_entries (
    entry_id     bigserial   PRIMARY KEY,
    transfer_id  uuid        NOT NULL REFERENCES transfers,
    account_id   uuid        NOT NULL REFERENCES accounts,
    direction    text        NOT NULL CHECK (direction IN ('debit', 'credit')),
    amount_cents bigint      NOT NULL CHECK (amount_cents > 0),
    kind         text        NOT NULL CHECK (kind IN ('pix_out', 'pix_out_return')),
    created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ledger_transfer_idx ON ledger_entries (transfer_id);
CREATE UNIQUE INDEX ledger_once_idx ON ledger_entries (transfer_id, kind, direction);

CREATE FUNCTION ledger_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'ledger_entries é só de inclusão (% bloqueado)', TG_OP;
END;
$$;
CREATE TRIGGER ledger_no_update_delete BEFORE UPDATE OR DELETE ON ledger_entries
    FOR EACH ROW EXECUTE FUNCTION ledger_append_only();
CREATE TRIGGER ledger_no_truncate BEFORE TRUNCATE ON ledger_entries
    FOR EACH STATEMENT EXECUTE FUNCTION ledger_append_only();

-- Idempotency-Key por client. response só é guardada quando a recusa aconteceu antes de
-- criar a transferência; senão, a repetição devolve o estado atual da transferência.
CREATE TABLE idempotency_keys (
    client_id    text        NOT NULL,
    idem_key     text        NOT NULL,
    request_hash char(64)    NOT NULL,
    transfer_id  uuid,
    status_code  int,
    response     jsonb,
    created_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (client_id, idem_key)
);

CREATE TABLE outbox (
    id            bigserial PRIMARY KEY,
    event_id      uuid        NOT NULL UNIQUE,
    topic         text        NOT NULL,
    partition_key text        NOT NULL,
    payload       jsonb       NOT NULL,
    traceparent   text,
    created_at    timestamptz NOT NULL DEFAULT now(),
    published_at  timestamptz,
    attempts      int         NOT NULL DEFAULT 0,
    last_error    text
);
CREATE INDEX outbox_pending_idx ON outbox (id) WHERE published_at IS NULL;
CREATE INDEX outbox_run_idx ON outbox ((payload->>'simulation_run_id'), topic);

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
GRANT SELECT, INSERT         ON customers, pix_keys, pix_directory, ledger_entries TO core_app;
GRANT SELECT, INSERT, UPDATE ON accounts, daily_usage, transfers, idempotency_keys, outbox TO core_app;
GRANT USAGE ON SEQUENCE ledger_entries_entry_id_seq, outbox_id_seq TO core_app;
