// Serviço de execução do MED (fase 3: só o caminho do analista).
//
//	med migrate  aplica as migrações (job med-migrate)
//	med serve    POST /med/requests com o token do analista: busca os fatos nas fontes
//	             oficiais (caso na API de casos, transferência no core), avalia o OPA
//	             embutido (analista.acoes) e só então chama o SPI simulado com a
//	             credencial do serviço, que fica no Vault e nunca sai daqui.
//
// Na fase 6 o mesmo serviço recebe as propostas do agente (pacote med.autonomia).
package main

import (
	"context"
	"embed"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/auth"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/config"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/dbx"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/httpx"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/kafkax"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/opax"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/otelx"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/outbox"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/svcx"
)

const (
	serviceName = "execucao-med"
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
	db, err := dbx.FromVault(ctx, vc, config.String("VAULT_DB_SECRET", "med-migrate/database"))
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
	db, err := dbx.FromVault(ctx, vc, config.String("VAULT_DB_SECRET", "med/database"))
	if err != nil {
		return err
	}
	defer db.Close()
	signing, err := vc.KV(ctx, config.String("VAULT_SIGNING_SECRET", "med/bundle-signing"))
	if err != nil {
		return err
	}
	issuer := config.MustString("OIDC_ISSUER")
	verifier, err := auth.NewVerifier(ctx, auth.Config{Issuer: issuer, JWKSURL: config.String("OIDC_JWKS_URL", ""),
		Audience: config.String("OIDC_AUDIENCE", "api-med")})
	if err != nil {
		return err
	}
	// A credencial do MED: o segredo do client servico-med, lido do Vault pelo AppRole deste
	// serviço. É com ela que o SPI aceita o pedido; quem pede (analista ou agente) nunca a vê.
	svcHTTP, clientID, err := svcx.ServiceClient(ctx, vc, config.String("VAULT_KEYCLOAK_SECRET", "med/keycloak"), issuer, 10*time.Second)
	if err != nil {
		return err
	}
	slog.Info("credencial do MED carregada do Vault", "client", clientID)
	engine, err := opax.New(ctx, opax.DenyAll("analista.acoes"))
	if err != nil {
		return err
	}
	producer, err := kafkax.NewProducer(config.List("KAFKA_BROKERS", []string{"kafka:9092"}))
	if err != nil {
		return err
	}
	defer producer.Close()

	errc := make(chan error, 3)
	go func() {
		errc <- engine.Follow(ctx, opax.BundleSource{URL: config.String("BUNDLE_URL", "http://politicas:8080/bundles/analista.tar.gz"),
			HTTP: svcHTTP, Key: signing["key"], Interval: config.Duration("BUNDLE_POLL", 5*time.Second)})
	}()
	relay := &outbox.Relay{DB: db, Producer: producer}
	go func() { errc <- relay.Run(ctx) }()

	svc := &Service{
		DB: db, OPA: engine, HTTP: svcHTTP,
		CasesURL: config.String("CASES_URL", "http://casos:8080"),
		CoreURL:  config.String("CORE_URL", "http://core:8080"),
		SPIURL:   config.String("SPI_URL", "http://spi:8080"),
	}
	mux := http.NewServeMux()
	httpx.Health(mux, map[string]httpx.Check{
		"postgres": func(ctx context.Context) error { return db.Ping(ctx) },
		"kafka":    producer.Ping,
		"politica": func(context.Context) error {
			if !engine.Loaded() {
				return errors.New("bundle analista ainda não carregado")
			}
			return nil
		},
	})
	svc.Register(mux, verifier)
	srv := &http.Server{Addr: config.String("HTTP_ADDR", ":8080"), Handler: otelx.HTTPHandler(mux, serviceName),
		ReadHeaderTimeout: 5 * time.Second}
	go func() { errc <- svcx.Serve(ctx, srv) }()
	return <-errc
}
