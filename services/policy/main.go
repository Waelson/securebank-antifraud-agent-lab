// Bundle-server das políticas do OPA embutido.
//
//	politicas migrate  aplica as migrações (job politicas-migrate)
//	politicas serve    serve os bundles OPA assinados (Rego do Git + data.config do
//	                   PostgreSQL) e a API de alteração do data.config com quatro olhos
//
// Os serviços (casos, execução do MED) baixam o bundle a cada poucos segundos e trocam a
// política em memória: uma alteração aprovada chega a eles sem reiniciar nada.
package main

import (
	"context"
	"embed"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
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
	serviceName = "politicas"
	version     = "0.3.0"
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
	db, err := dbx.FromVault(ctx, vc, config.String("VAULT_DB_SECRET", "politicas-migrate/database"))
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
	db, err := dbx.FromVault(ctx, vc, config.String("VAULT_DB_SECRET", "politicas/database"))
	if err != nil {
		return err
	}
	defer db.Close()
	signing, err := vc.KV(ctx, config.String("VAULT_SIGNING_SECRET", "politicas/bundle-signing"))
	if err != nil {
		return err
	}
	if signing["key"] == "" {
		return fmt.Errorf("chave de assinatura dos bundles ausente no Vault")
	}
	verifier, err := auth.NewVerifier(ctx, auth.Config{Issuer: config.MustString("OIDC_ISSUER"),
		JWKSURL: config.String("OIDC_JWKS_URL", ""), Audience: config.String("OIDC_AUDIENCE", "api-politicas")})
	if err != nil {
		return err
	}
	producer, err := kafkax.NewProducer(config.List("KAFKA_BROKERS", []string{"kafka:9092"}))
	if err != nil {
		return err
	}
	defer producer.Close()

	api := &API{
		Store:   &Store{db: db},
		Dir:     config.String("POLICIES_DIR", "/policies"),
		Key:     signing["key"],
		Clients: config.List("BUNDLE_CLIENTS", []string{"casos", "servico-med"}),
		cache:   map[string]cached{},
	}
	if _, err := os.Stat(filepath.Join(api.Dir, "analista_acoes.rego")); err != nil {
		return fmt.Errorf("POLICIES_DIR sem as políticas: %w", err)
	}
	for name, d := range definitions {
		if err := api.seed(ctx, d); err != nil {
			return fmt.Errorf("semear %s: %w", name, err)
		}
	}

	errc := make(chan error, 2)
	relay := &outbox.Relay{DB: db, Producer: producer}
	go func() { errc <- relay.Run(ctx) }()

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
