-- Fase 6: agente autônomo. O worker investiga a partir de case.opened e pode propor MED;
-- quem decide é o serviço de execução do MED (med.autonomia). A API de casos guarda:
--   * a investigação (idempotência por case_id + versão do agente);
--   * o resultado da proposta (executada: o caso é decidido pelo agente; negada: o caso
--     segue na fila do analista com o motivo);
--   * a contestação do MED automático pelo analista.
ALTER TABLE cases
    ADD COLUMN decided_by_agent     boolean NOT NULL DEFAULT false,
    ADD COLUMN agent_med_status     text CHECK (agent_med_status IN ('executed', 'denied', 'failed')),
    ADD COLUMN agent_med_reasons    jsonb,
    ADD COLUMN agent_med_info       jsonb,       -- confiança composta, sinais e limites (med.autonomia)
    ADD COLUMN agent_contested_by   text,
    ADD COLUMN agent_contested_at   timestamptz,
    ADD COLUMN agent_contest_reason text;

CREATE TABLE agent_investigations (
    case_id       uuid        NOT NULL REFERENCES cases (case_id),
    agent_version text        NOT NULL,
    actor_client  text        NOT NULL,
    status        text        NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'done')),
    attempts      int         NOT NULL DEFAULT 1,
    output_id     uuid,
    started_at    timestamptz NOT NULL DEFAULT now(),
    finished_at   timestamptz,
    PRIMARY KEY (case_id, agent_version)
);
CREATE INDEX agent_investigations_started_idx ON agent_investigations (started_at DESC);

GRANT SELECT, INSERT, UPDATE ON agent_investigations TO casos_app;
-- agent_outputs e case_events: a API lê as saídas do agente por output_id para a proposta.
CREATE INDEX IF NOT EXISTS agent_outputs_actor_idx ON agent_outputs (actor_client, created_at DESC);
