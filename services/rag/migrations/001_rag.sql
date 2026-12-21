-- Plataforma de conhecimento (RAG multi-tenant, fase 4). Job rag-migrate (usuário dono);
-- o serviço roda com rag_app, que não é dono das tabelas e não tem BYPASSRLS.
--
-- Isolamento por tenant: toda tabela com conteúdo tem a coluna tenant e uma política de
-- RLS que compara com current_setting('app.tenant'). A API abre cada transação com
-- set_config('app.tenant', <tenant do token>, true). Sem esse valor, nenhuma linha aparece:
-- se um filtro da aplicação falhar, o banco ainda não devolve conteúdo de outro tenant.
-- A extensão vector é criada pelo vault-init (superusuário) antes desta migração.

-- Tenants: só o cadastro (o admin da plataforma cria, mas não lê conteúdo). Sem RLS.
CREATE TABLE tenants (
    tenant_id  text        PRIMARY KEY CHECK (tenant_id ~ '^[a-z][a-z0-9_-]{1,39}$'),
    name       text        NOT NULL,
    created_by text        NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO tenants (tenant_id, name, created_by) VALUES
    ('antifraude', 'Prevenção a fraudes PIX', 'sistema'),
    ('pld', 'Prevenção à lavagem de dinheiro', 'sistema');

CREATE FUNCTION app_tenant() RETURNS text LANGUAGE sql STABLE AS
$$ SELECT nullif(current_setting('app.tenant', true), '') $$;

-- Documento lógico: título, coleção, dono. O conteúdo fica nas versões.
CREATE TABLE documents (
    document_id        uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant             text        NOT NULL REFERENCES tenants (tenant_id),
    collection         text        NOT NULL,
    title              text        NOT NULL,
    owner              text        NOT NULL,     -- área ou pessoa responsável pelo conteúdo
    tags               text[]      NOT NULL DEFAULT '{}',
    created_by         text        NOT NULL,
    created_at         timestamptz NOT NULL DEFAULT now(),
    published_version  uuid                      -- versão em vigor (NULL: nenhuma publicada)
);
CREATE INDEX documents_tenant_idx ON documents (tenant, collection, created_at DESC);

CREATE TABLE document_versions (
    version_id      uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    document_id     uuid        NOT NULL REFERENCES documents (document_id),
    tenant          text        NOT NULL REFERENCES tenants (tenant_id),
    version_no      int         NOT NULL,
    status          text        NOT NULL CHECK (status IN (
                        'received', 'processing', 'rejected_auto', 'pending_review',
                        'awaiting_second_approval', 'approved', 'published', 'publish_failed',
                        'rejected', 'superseded', 'archived', 'retired')),
    filename        text        NOT NULL,
    file_type       text        NOT NULL CHECK (file_type IN ('pdf', 'docx', 'txt', 'md')),
    size_bytes      int         NOT NULL,
    sha256          text        NOT NULL,
    classification  text        NOT NULL CHECK (classification IN ('publico', 'interno', 'confidencial', 'restrito')),
    valid_from      timestamptz NOT NULL,
    valid_until     timestamptz,                 -- NULL: sem prazo
    uploaded_by     text        NOT NULL,
    uploaded_at     timestamptz NOT NULL DEFAULT now(),
    extracted_text  text,                        -- texto extraído JÁ mascarado (sem PII)
    pages           int,
    pii_found       int         NOT NULL DEFAULT 0,
    requires_two    boolean     NOT NULL DEFAULT false, -- quatro olhos (coleção crítica ou alerta de injection)
    rejected_by     text,
    rejected_reason text,
    published_at    timestamptz,
    embedding_model text,
    chunks_digest   text,                        -- SHA-256 dos hashes dos chunks, em ordem
    last_error      text,
    UNIQUE (document_id, version_no),
    CONSTRAINT vigencia CHECK (valid_until IS NULL OR valid_until > valid_from)
);
CREATE INDEX versions_queue_idx ON document_versions (tenant, status, uploaded_at);
CREATE INDEX versions_doc_idx   ON document_versions (document_id, version_no DESC);

-- Quarentena: o arquivo original até a decisão do curador. Depois da publicação ou da
-- rejeição o conteúdo é apagado (fica o hash na versão e na auditoria).
CREATE TABLE quarantine_files (
    version_id uuid  PRIMARY KEY REFERENCES document_versions (version_id),
    tenant     text  NOT NULL REFERENCES tenants (tenant_id),
    content    bytea NOT NULL
);

CREATE TABLE version_alerts (
    alert_id        bigserial   PRIMARY KEY,
    version_id      uuid        NOT NULL REFERENCES document_versions (version_id),
    tenant          text        NOT NULL REFERENCES tenants (tenant_id),
    kind            text        NOT NULL CHECK (kind IN ('pii', 'prompt_injection', 'hidden_text', 'extraction')),
    severity        text        NOT NULL CHECK (severity IN ('info', 'warning', 'high')),
    rule            text        NOT NULL,
    detail          text        NOT NULL,
    excerpt         text,                        -- trecho já mascarado
    status          text        NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'resolved')),
    resolved_by     text,
    resolution_note text,
    resolved_at     timestamptz
);
CREATE INDEX alerts_version_idx ON version_alerts (version_id, alert_id);

-- Aprovações (uma por curador). Quem enviou nunca aprova a própria versão.
CREATE TABLE version_approvals (
    version_id  uuid        NOT NULL REFERENCES document_versions (version_id),
    tenant      text        NOT NULL REFERENCES tenants (tenant_id),
    approver    text        NOT NULL,
    note        text        NOT NULL DEFAULT '',
    digest      text        NOT NULL,           -- SHA-256(versão, hash do arquivo, aprovador, momento)
    approved_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (version_id, approver)
);

-- Linha do tempo da pipeline (tela "status da pipeline"). A trilha oficial é a auditoria.
CREATE TABLE version_events (
    id         bigserial   PRIMARY KEY,
    version_id uuid        NOT NULL REFERENCES document_versions (version_id),
    tenant     text        NOT NULL REFERENCES tenants (tenant_id),
    step       text        NOT NULL,
    actor      text        NOT NULL,
    detail     jsonb       NOT NULL DEFAULT '{}',
    at         timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX version_events_idx ON version_events (version_id, id);

-- Chunks publicados (ou prontos para publicar). active = da versão em vigor do documento.
-- O embedding só é calculado depois da aprovação; antes disso fica NULL.
CREATE TABLE chunks (
    chunk_id        uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    version_id      uuid        NOT NULL REFERENCES document_versions (version_id),
    document_id     uuid        NOT NULL REFERENCES documents (document_id),
    tenant          text        NOT NULL REFERENCES tenants (tenant_id),
    collection      text        NOT NULL,
    ord             int         NOT NULL,
    text            text        NOT NULL,       -- já mascarado
    sha256          text        NOT NULL,
    classification  text        NOT NULL,
    valid_from      timestamptz NOT NULL,
    valid_until     timestamptz,
    active          boolean     NOT NULL DEFAULT false,
    embedding_model text,
    embedding       vector(1536),
    UNIQUE (version_id, ord)
);
CREATE INDEX chunks_active_idx ON chunks (tenant, collection) WHERE active;
CREATE INDEX chunks_embedding_idx ON chunks USING hnsw (embedding vector_cosine_ops);

-- Consultas (painel de uso). A pergunta fica mascarada.
CREATE TABLE search_log (
    search_id        uuid        PRIMARY KEY,
    tenant           text        NOT NULL REFERENCES tenants (tenant_id),
    at               timestamptz NOT NULL DEFAULT now(),
    caller           text        NOT NULL,
    actor_type       text        NOT NULL,
    case_id          text,
    question_masked  text        NOT NULL,
    collections      text[]      NOT NULL DEFAULT '{}',
    found            boolean     NOT NULL,
    top_score        double precision,
    results          jsonb       NOT NULL DEFAULT '[]',
    latency_ms       int         NOT NULL
);
CREATE INDEX search_log_idx ON search_log (tenant, at DESC);

-- RLS: o app só enxerga as linhas do tenant da transação.
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['documents', 'document_versions', 'quarantine_files', 'version_alerts',
                           'version_approvals', 'version_events', 'chunks', 'search_log'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant_isolation ON %I USING (tenant = app_tenant()) WITH CHECK (tenant = app_tenant())', t);
  END LOOP;
END $$;

-- Fila de trabalho do processador (processar upload, publicar aprovado). Sem conteúdo,
-- só o id da versão e o tenant, para o worker abrir a transação certa. Sem RLS.
CREATE TABLE jobs (
    job_id     bigserial   PRIMARY KEY,
    version_id uuid        NOT NULL,
    tenant     text        NOT NULL REFERENCES tenants (tenant_id),
    kind       text        NOT NULL CHECK (kind IN ('process', 'publish')),
    status     text        NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'done', 'failed')),
    attempts   int         NOT NULL DEFAULT 0,
    last_error text,
    run_after  timestamptz NOT NULL DEFAULT now(),
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX jobs_pending_idx ON jobs (run_after) WHERE status = 'pending';

GRANT SELECT, INSERT ON tenants TO rag_app;
GRANT SELECT, INSERT, UPDATE ON documents, document_versions, version_alerts, version_events,
    chunks, jobs TO rag_app;
GRANT SELECT, INSERT, DELETE ON quarantine_files TO rag_app;
GRANT SELECT, INSERT ON version_approvals, search_log TO rag_app;
GRANT USAGE ON SEQUENCE version_alerts_alert_id_seq, version_events_id_seq, jobs_job_id_seq TO rag_app;
GRANT EXECUTE ON FUNCTION app_tenant() TO rag_app;
