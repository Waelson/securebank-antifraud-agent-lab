-- Bundle-server: versões do data.config de cada política, com quatro olhos.
-- Job politicas-migrate (usuário dono); o serviço roda com politicas_app.

CREATE TABLE config_versions (
    config_id      bigserial   PRIMARY KEY,
    bundle         text        NOT NULL,                 -- ex.: analista
    data           jsonb       NOT NULL,                 -- vira data.config no bundle
    status         text        NOT NULL CHECK (status IN ('proposed', 'active', 'superseded', 'rejected')),
    base_config_id bigint      REFERENCES config_versions (config_id), -- versão ativa quando foi proposta
    proposed_by    text        NOT NULL,
    justification  text        NOT NULL,
    approved_by    text,                                 -- ou quem rejeitou
    decision_note  text,
    created_at     timestamptz NOT NULL DEFAULT now(),
    decided_at     timestamptz,
    -- Quatro olhos também no banco: quem aprova nunca é quem propôs.
    CONSTRAINT quatro_olhos CHECK (status <> 'active' OR approved_by IS DISTINCT FROM proposed_by OR proposed_by = 'sistema')
);

-- Uma só versão ativa por bundle.
CREATE UNIQUE INDEX config_versions_one_active ON config_versions (bundle) WHERE status = 'active';
CREATE INDEX config_versions_bundle_idx ON config_versions (bundle, config_id DESC);

GRANT SELECT, INSERT, UPDATE ON config_versions TO politicas_app;
GRANT USAGE ON SEQUENCE config_versions_config_id_seq TO politicas_app;
