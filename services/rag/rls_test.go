package main

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/dbx"
)

// TestRLS roda contra um PostgreSQL com pgvector de verdade (RAG_TEST_DATABASE_URL, superusuário),
// por exemplo:
//
//	docker run -d --rm -p 55432:5432 -e POSTGRES_PASSWORD=x pgvector/pgvector:1.0.0-pg18
//	RAG_TEST_DATABASE_URL=postgres://postgres:x@localhost:55432/postgres?sslmode=disable go test ./services/rag/
//
// Confere que o usuário da aplicação (rag_app) só enxerga as linhas do tenant da transação,
// mesmo numa consulta sem filtro, e que sem app.tenant não enxerga nada.
func TestRLS(t *testing.T) {
	dsn := os.Getenv("RAG_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("RAG_TEST_DATABASE_URL não definido")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(ctx)
	db := fmt.Sprintf("rag_test_%d", time.Now().UnixNano())
	for _, q := range []string{
		`DO $$ BEGIN CREATE ROLE rag_owner LOGIN PASSWORD 'o'; EXCEPTION WHEN duplicate_object THEN NULL; END $$`,
		`DO $$ BEGIN CREATE ROLE rag_app LOGIN PASSWORD 'a'; EXCEPTION WHEN duplicate_object THEN NULL; END $$`,
		`CREATE DATABASE ` + db + ` OWNER rag_owner`,
	} {
		if _, err := admin.Exec(ctx, q); err != nil {
			t.Fatal(q, err)
		}
	}
	defer admin.Exec(context.Background(), `DROP DATABASE `+db+` WITH (FORCE)`)
	u, _ := url.Parse(dsn)
	u.Path = "/" + db
	super, err := pgx.Connect(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`CREATE EXTENSION vector`, `REVOKE CREATE ON SCHEMA public FROM PUBLIC`,
		`GRANT USAGE ON SCHEMA public TO rag_app`, `GRANT CREATE ON SCHEMA public TO rag_owner`} {
		if _, err := super.Exec(ctx, q); err != nil {
			t.Fatal(q, err)
		}
	}
	super.Close(ctx)

	as := func(user, pass string) *pgxpool.Pool {
		v := *u
		v.User = url.UserPassword(user, pass)
		p, err := pgxpool.New(ctx, v.String())
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	owner := as("rag_owner", "o")
	defer owner.Close()
	if _, err := dbx.Migrate(ctx, owner, migrationsFS, "migrations"); err != nil {
		t.Fatal(err)
	}
	app := as("rag_app", "a")
	defer app.Close()

	// Um documento em cada tenant, gravado pelo app.
	docs := map[string]string{}
	for _, tenant := range []string{"antifraude", "pld"} {
		err := inTenant(ctx, app, tenant, func(tx pgx.Tx) error {
			var id string
			err := tx.QueryRow(ctx, `INSERT INTO documents (tenant, collection, title, owner, created_by)
				VALUES ($1,'politicas','doc '||$1,'x','teste') RETURNING document_id`, tenant).Scan(&id)
			docs[tenant] = id
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	// Gravar linha de outro tenant é barrado pelo WITH CHECK.
	err = inTenant(ctx, app, "antifraude", func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO documents (tenant, collection, title, owner, created_by) VALUES ('pld','politicas','x','x','x')`)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "row-level security") {
		t.Fatalf("inserir no tenant pld com app.tenant=antifraude deveria falhar pela RLS: %v", err)
	}
	// Consulta sem nenhum filtro só vê o próprio tenant.
	for tenant, id := range docs {
		_ = inTenant(ctx, app, tenant, func(tx pgx.Tx) error {
			var n int
			var only string
			if err := tx.QueryRow(ctx, `SELECT count(*), min(document_id::text) FROM documents`).Scan(&n, &only); err != nil {
				t.Fatal(err)
			}
			if n != 1 || only != id {
				t.Errorf("tenant %s: viu %d documento(s) sem filtro (esperado só o próprio)", tenant, n)
			}
			return nil
		})
	}
	// Sem app.tenant (ex.: alguém esqueceu o inTenant): nada aparece.
	var n int
	if err := app.QueryRow(ctx, `SELECT count(*) FROM documents`).Scan(&n); err != nil || n != 0 {
		t.Errorf("sem app.tenant o app viu %d documento(s) (err %v)", n, err)
	}
	// O app não consegue desligar a RLS.
	if _, err := app.Exec(ctx, `ALTER TABLE documents DISABLE ROW LEVEL SECURITY`); err == nil {
		t.Error("rag_app não deveria conseguir alterar a tabela")
	}
	// Tipo vector e índice HNSW funcionam com o usuário do app.
	err = inTenant(ctx, app, "antifraude", func(tx pgx.Tx) error {
		var vid string
		if err := tx.QueryRow(ctx, `INSERT INTO document_versions (document_id, tenant, version_no, status, filename, file_type,
			size_bytes, sha256, classification, valid_from, uploaded_by) VALUES ($1,'antifraude',1,'published','a.md','md',1,'x',
			'interno',now(),'t') RETURNING version_id`, docs["antifraude"]).Scan(&vid); err != nil {
			return err
		}
		vec := make([]float32, 1536)
		vec[0] = 1
		_, err := tx.Exec(ctx, `INSERT INTO chunks (version_id, document_id, tenant, collection, ord, text, sha256, classification,
			valid_from, active, embedding_model, embedding) VALUES ($1,$2,'antifraude','politicas',0,'t','h','interno',now(),true,'m',$3::vector)`,
			vid, docs["antifraude"], vectorLiteral(vec))
		if err != nil {
			return err
		}
		var score float64
		return tx.QueryRow(ctx, `SELECT 1 - (embedding <=> $1::vector) FROM chunks ORDER BY embedding <=> $1::vector LIMIT 1`,
			vectorLiteral(vec)).Scan(&score)
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = inTenant(ctx, app, "pld", func(tx pgx.Tx) error {
		var n int
		_ = tx.QueryRow(ctx, `SELECT count(*) FROM chunks`).Scan(&n)
		if n != 0 {
			t.Errorf("tenant pld viu %d chunk(s) do antifraude", n)
		}
		return nil
	})
}
