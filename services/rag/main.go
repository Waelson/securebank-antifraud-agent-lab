// Plataforma de conhecimento (RAG multi-tenant, fase 4).
//
//	rag migrate  aplica as migrações (job rag-migrate)
//	rag serve    API de ingestão e busca: upload em quarentena, validação do tipo real,
//	             extração (rag-processador), varredura de PII e prompt injection, fila do
//	             curador com quatro olhos nas coleções críticas, publicação versionada com
//	             vigência e rollback, e POST /search com o tenant vindo do token.
//
// Todo acesso a conteúdo passa por uma transação com app.tenant definido: as políticas de
// RLS do PostgreSQL isolam os tenants mesmo se um filtro da aplicação falhar.
package main

import (
	"context"
	"embed"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/auth"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/config"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/dbx"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/httpx"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/kafkax"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/otelx"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/outbox"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/svcx"
)

const (
	serviceName = "rag-api"
	version     = "0.4.0"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

func main() {
	svcx.Main(serviceName, map[string]svcx.Command{"migrate": migrate, "serve": serve})
}

func migrate(ctx context.Context) error {
	vc, err := svcx.VaultLogin(ctx)
	if err != nil {
		return err
	}
	db, err := dbx.FromVault(ctx, vc, config.String("VAULT_DB_SECRET", "rag-migrate/database"))
	if err != nil {
		return err
	}
	defer db.Close()
	applied, err := dbx.Migrate(ctx, db, migrationsFS, "migrations")
	if err != nil {
		return err
	}
	slog.Info("migrações aplicadas", "novas", applied)
	return nil
}

// parseMins lê "modelo=0.3,outro=0.1" (RAG_MIN_RELEVANCE).
func parseMins(spec string) map[string]float64 {
	out := map[string]float64{}
	for _, part := range strings.Split(spec, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		if f, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil {
			out[strings.TrimSpace(k)] = f
		}
	}
	return out
}

func serve(ctx context.Context) error {
	shutdown, err := otelx.Setup(ctx, serviceName, version)
	if err != nil {
		return err
	}
	defer func() {
		c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = shutdown(c)
	}()
	vc, err := svcx.VaultLogin(ctx)
	if err != nil {
		return err
	}
	db, err := dbx.FromVault(ctx, vc, config.String("VAULT_DB_SECRET", "rag/database"))
	if err != nil {
		return err
	}
	defer db.Close()
	issuer := config.MustString("OIDC_ISSUER")
	verifier, err := auth.NewVerifier(ctx, auth.Config{Issuer: issuer, JWKSURL: config.String("OIDC_JWKS_URL", ""),
		Audience: config.String("OIDC_AUDIENCE", "api-rag")})
	if err != nil {
		return err
	}
	// Token de serviço do client rag-ingestao: só para chamar o rag-processador.
	procHTTP, _, err := svcx.ServiceClient(ctx, vc, config.String("VAULT_KEYCLOAK_SECRET", "rag/keycloak"), issuer, 90*time.Second)
	if err != nil {
		return err
	}
	producer, err := kafkax.NewProducer(config.List("KAFKA_BROKERS", []string{"kafka:9092"}))
	if err != nil {
		return err
	}
	defer producer.Close()

	proc := &Processor{URL: strings.TrimRight(config.String("PROCESSOR_URL", "http://rag-processador:8080"), "/"), HTTP: procHTTP}
	errc := make(chan error, 3)
	relay := &outbox.Relay{DB: db, Producer: producer}
	go func() { errc <- relay.Run(ctx) }()
	worker := &Worker{DB: db, Proc: proc, Interval: config.Duration("JOB_POLL", time.Second)}
	go func() { errc <- worker.Run(ctx) }()

	api := &API{DB: db, Proc: proc,
		MinRelevance: parseMins(config.String("RAG_MIN_RELEVANCE", "openai/text-embedding-3-small=0.30,local/hash-ngram-v1=0.12")),
		DefaultMin:   0.3, MaxK: 8}
	mux := http.NewServeMux()
	httpx.Health(mux, map[string]httpx.Check{
		"postgres": func(ctx context.Context) error { return db.Ping(ctx) },
		"kafka":    producer.Ping,
	})
	api.Register(mux, verifier)
	srv := &http.Server{Addr: config.String("HTTP_ADDR", ":8080"), Handler: otelx.HTTPHandler(mux, serviceName),
		ReadHeaderTimeout: 5 * time.Second}
	go func() { errc <- svcx.Serve(ctx, srv) }()
	return <-errc
}
