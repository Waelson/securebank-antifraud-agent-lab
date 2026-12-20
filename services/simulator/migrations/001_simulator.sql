-- Simulador: perfis das contas sintéticas, recebedores, execuções e log das transações.
-- Executada pelo job simulator-migrate com o dono (simulador_owner).

CREATE TABLE sim_accounts (
    account_id       uuid    PRIMARY KEY,
    customer_id      uuid    NOT NULL,
    display_name     text    NOT NULL,
    segment          text    NOT NULL,
    role             text    NOT NULL CHECK (role IN ('cliente', 'vitima')),
    avg_amount_cents bigint  NOT NULL,
    device_id        text    NOT NULL,
    home_lat         double precision NOT NULL,
    home_lon         double precision NOT NULL,
    usual_payees     text[]  NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT now()
);

-- kind=legit: recebedores habituais (comércio, contatos); kind=mule: laranjas.
CREATE TABLE sim_payees (
    pix_key        text        PRIMARY KEY,
    kind           text        NOT NULL CHECK (kind IN ('legit', 'mule')),
    holder_name    text        NOT NULL,
    key_created_at timestamptz NOT NULL,
    flagged        boolean     NOT NULL DEFAULT false
);

CREATE TABLE runs (
    run_id          uuid        PRIMARY KEY,
    status          text        NOT NULL CHECK (status IN ('running', 'paused', 'completed', 'stopped', 'failed', 'discarded')),
    request         jsonb       NOT NULL,
    created_by      text        NOT NULL,
    created_by_name text,
    started_at      timestamptz NOT NULL DEFAULT now(),
    finished_at     timestamptz,
    sent            int         NOT NULL DEFAULT 0,
    answered        int         NOT NULL DEFAULT 0,
    errors          int         NOT NULL DEFAULT 0,
    error           text
);

CREATE TABLE run_transfers (
    seq              bigserial   PRIMARY KEY,
    run_id           uuid        NOT NULL REFERENCES runs ON DELETE CASCADE,
    transfer_id      uuid        UNIQUE,
    idempotency_key  text        NOT NULL,
    scenario_id      text        NOT NULL,
    instance_id      text,
    label            text        NOT NULL CHECK (label IN ('fraud', 'legit')),
    segment          text        NOT NULL,
    account_id       uuid        NOT NULL,
    amount_cents     bigint      NOT NULL,
    http_status      int         NOT NULL,
    core_status      text,
    decision         text,
    score            double precision,
    reasons          jsonb       NOT NULL DEFAULT '[]',
    rules_hit        jsonb       NOT NULL DEFAULT '[]',
    model_version    text,
    latency_ms       double precision NOT NULL,
    fraud_latency_ms double precision,
    step_up_mode     text        NOT NULL DEFAULT 'auto',
    step_up_result   text,
    error            text,
    trace_id         text        NOT NULL,
    sent_at          timestamptz NOT NULL,
    simulated_at     timestamptz NOT NULL,
    final_at         timestamptz
);
CREATE INDEX run_transfers_run_idx ON run_transfers (run_id, seq);

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
GRANT SELECT, INSERT                 ON sim_accounts, sim_payees TO simulador_app;
GRANT SELECT, INSERT, UPDATE         ON runs TO simulador_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON run_transfers TO simulador_app;
GRANT USAGE ON SEQUENCE run_transfers_seq_seq TO simulador_app;
