-- Trilha de auditoria só de inclusão, com hash encadeado.
-- Executada pelo job audit-migrate com o usuário dono (audit_owner).
-- O serviço roda com audit_app, que só tem SELECT e INSERT.

CREATE TABLE audit_records (
    seq               bigserial   PRIMARY KEY,
    record_id         uuid        NOT NULL UNIQUE,
    source_event_id   uuid        NOT NULL UNIQUE,   -- idempotência por event_id
    event_type        text        NOT NULL,          -- a ação
    topic             text        NOT NULL,
    kafka_partition   int         NOT NULL,
    kafka_offset      bigint      NOT NULL,
    producer          text        NOT NULL,
    occurred_at       timestamptz NOT NULL,
    recorded_at       timestamptz NOT NULL,
    trace_id          text        NOT NULL,
    simulation_run_id text,
    case_id           text,
    actor_type        text,
    actor_id          text,
    acting_for        text,
    model_version     text,
    policy_version    text,
    payload           jsonb       NOT NULL,          -- para consulta
    payload_raw       bytea       NOT NULL,          -- bytes exatos que entram no hash
    prev_hash         char(64)    NOT NULL,
    hash              char(64)    NOT NULL UNIQUE
);

CREATE INDEX audit_records_trace_idx ON audit_records (trace_id);
CREATE INDEX audit_records_case_idx  ON audit_records (case_id) WHERE case_id IS NOT NULL;
CREATE INDEX audit_records_actor_idx ON audit_records (actor_id) WHERE actor_id IS NOT NULL;
CREATE INDEX audit_records_run_idx   ON audit_records (simulation_run_id) WHERE simulation_run_id IS NOT NULL;

-- Defesa em profundidade: nem o dono altera ou apaga registros sem antes remover o
-- gatilho, o que fica visível. A verificação da cadeia detecta qualquer alteração.
CREATE FUNCTION audit_records_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_records é só de inclusão (% bloqueado)', TG_OP;
END;
$$;

CREATE TRIGGER audit_records_no_update_delete
    BEFORE UPDATE OR DELETE ON audit_records
    FOR EACH ROW EXECUTE FUNCTION audit_records_append_only();

CREATE TRIGGER audit_records_no_truncate
    BEFORE TRUNCATE ON audit_records
    FOR EACH STATEMENT EXECUTE FUNCTION audit_records_append_only();

REVOKE ALL ON audit_records FROM PUBLIC;
GRANT SELECT, INSERT ON audit_records TO audit_app;
GRANT USAGE ON SEQUENCE audit_records_seq_seq TO audit_app;
