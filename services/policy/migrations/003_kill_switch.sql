-- Fase 6: kill switch. Desligar uma autonomia (MED automático, worker do agente, MED do
-- analista, ferramentas MCP) é o lado seguro: uma pessoa só faz, sem quatro olhos, e a versão
-- fica marcada como kill_switch. Religar é uma proposta comum, com quatro olhos.
ALTER TABLE config_versions ADD COLUMN kind text NOT NULL DEFAULT 'change' CHECK (kind IN ('change', 'kill_switch'));
ALTER TABLE config_versions DROP CONSTRAINT quatro_olhos;
ALTER TABLE config_versions ADD CONSTRAINT quatro_olhos
    CHECK (status <> 'active' OR approved_by IS DISTINCT FROM proposed_by OR proposed_by = 'sistema' OR kind = 'kill_switch');
