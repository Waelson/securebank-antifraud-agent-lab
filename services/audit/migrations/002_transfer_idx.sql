-- Fase 3: a trilha de um caso junta os eventos do caso (case_id) com os da transferência
-- (pix.*, fraud.*), que não têm case_id. Índice de expressão: nenhuma coluna nova e
-- nenhum registro alterado, então a cadeia de hashes continua a mesma.
CREATE INDEX IF NOT EXISTS audit_records_transfer_idx ON audit_records ((payload->'data'->>'transfer_id'));
