-- Fase 5: saídas do agente assistido (dossiê e respostas do chat) anexadas ao caso.
-- O conteúdo chega pseudonimizado (tokens CLI_, CHV_, TRF_...): a tela do caso troca os
-- tokens pelos valores mascarados na hora de mostrar (pseudonimizador /reidentify).
CREATE TABLE agent_outputs (
    output_id          uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    case_id            uuid        NOT NULL REFERENCES cases (case_id),
    kind               text        NOT NULL CHECK (kind IN ('dossier', 'chat')),
    status             text        NOT NULL CHECK (status IN ('complete', 'incomplete')),
    question           text,                       -- pergunta do analista (chat)
    content            jsonb       NOT NULL,       -- dossiê ou resposta, já validados
    tool_calls         jsonb       NOT NULL DEFAULT '[]',
    citations_total    int         NOT NULL DEFAULT 0,
    citations_invalid  int         NOT NULL DEFAULT 0,
    recommendation     text,
    confidence         double precision,
    agent_version      text        NOT NULL,
    prompt_version     text,
    model              text,
    actor_client       text        NOT NULL,       -- agente-assistente ou agente-investigador
    on_behalf_of       text,                       -- analista (token exchange)
    trace_id           text,
    created_at         timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX agent_outputs_case_idx ON agent_outputs (case_id, created_at DESC);

GRANT SELECT, INSERT ON agent_outputs TO casos_app;
