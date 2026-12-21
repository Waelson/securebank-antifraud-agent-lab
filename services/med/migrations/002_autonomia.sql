-- Fase 6: MED proposto pelo agente (med.autonomia). Guarda o dossiê que sustentou a
-- proposta e o que a política calculou (confiança composta, sinais, limites).
ALTER TABLE med_requests
    ADD COLUMN output_id   uuid,
    ADD COLUMN policy_info jsonb;
CREATE INDEX med_requests_agent_idx ON med_requests (created_at DESC) WHERE proposer = 'agent';
