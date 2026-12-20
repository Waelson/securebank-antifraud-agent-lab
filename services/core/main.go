// Core de conta corrente.
//
//	core migrate  aplica as migrações com o usuário dono (job core-migrate)
//	core serve    API pública do PIX Out, relay da outbox e workers de liquidação,
//	              expiração do step-up e recuperação
package main

import (
	"context"
	"embed"
	"log/slog"
	"net/http"
	"time"
	_ "time/tzdata" // a imagem distroless não tem o banco de fusos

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
	serviceName = "core"
	version     = "0.2.0"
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
	db, err := dbx.FromVault(ctx, vc, config.String("VAULT_DB_SECRET", "core-migrate/database"))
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
	db, err := dbx.FromVault(ctx, vc, config.String("VAULT_DB_SECRET", "core/database"))
	if err != nil {
		return err
	}
	defer db.Close()

	issuer := config.MustString("OIDC_ISSUER")
	verifier, err := auth.NewVerifier(ctx, auth.Config{Issuer: issuer, JWKSURL: config.String("OIDC_JWKS_URL", ""),
		Audience: config.String("OIDC_AUDIENCE", "api-core")})
	if err != nil {
		return err
	}
	// Um só token de serviço (client core) para o antifraude e o SPI; a chamada ao
	// antifraude é cortada pelo contexto em FRAUD_TIMEOUT.
	svcHTTP, _, err := svcx.ServiceClient(ctx, vc, config.String("VAULT_KEYCLOAK_SECRET", "core/keycloak"), issuer, 5*time.Second)
	if err != nil {
		return err
	}
	loc, err := time.LoadLocation(config.String("CORE_TIMEZONE", "America/Sao_Paulo"))
	if err != nil {
		return err
	}
	producer, err := kafkax.NewProducer(config.List("KAFKA_BROKERS", []string{"kafka:9092"}))
	if err != nil {
		return err
	}
	defer producer.Close()

	s := &Service{
		DB:        db,
		Fraud:     &FraudClient{URL: config.String("FRAUD_URL", "http://antifraude:8080"), HTTP: svcHTTP, Timeout: config.Duration("FRAUD_TIMEOUT", 150*time.Millisecond)},
		StepUpTTL: config.Duration("STEP_UP_TTL", 30*time.Second),
		Location:  loc,
	}
	s.initMetrics()
	// Aquece o token de serviço antes da primeira transferência: o pedido ao Keycloak
	// não pode consumir os 150 ms do antifraude.
	warm, _ := http.NewRequestWithContext(ctx, http.MethodGet, s.Fraud.URL+"/healthz", nil)
	if resp, err := svcHTTP.Do(warm); err == nil {
		resp.Body.Close()
	} else {
		slog.Warn("antifraude ainda não respondeu no aquecimento", "erro", err)
	}

	workers := &Workers{S: s, SPI: &SPIClient{URL: config.String("SPI_URL", "http://spi:8080"), HTTP: svcHTTP},
		Interval: config.Duration("WORKER_INTERVAL", time.Second), StuckAfter: config.Duration("STUCK_AFTER", 30*time.Second)}
	relay := &outbox.Relay{DB: db, Producer: producer}
	errc := make(chan error, 2)
	go func() { errc <- relay.Run(ctx) }()
	go func() { errc <- workers.Run(ctx) }()

	mux := http.NewServeMux()
	httpx.Health(mux, map[string]httpx.Check{
		"postgres": func(ctx context.Context) error { return db.Ping(ctx) },
		"kafka":    producer.Ping,
	})
	api := &API{S: s, LabMode: config.String("LAB_MODE", "false") == "true", LabClients: config.List("LAB_CLIENTS", []string{"simulador", "lab-smoke"})}
	api.Register(mux, verifier)
	srv := &http.Server{Addr: config.String("HTTP_ADDR", ":8080"), Handler: otelx.HTTPHandler(mux, serviceName),
		ReadHeaderTimeout: 5 * time.Second}

	go func() { errc <- svcx.Serve(ctx, srv) }()
	err = <-errc
	return err
}
