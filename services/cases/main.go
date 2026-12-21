// API de casos (sistema de análise de fraude, fase 3).
//
//	casos migrate  aplica as migrações (job casos-migrate)
//	casos serve    consome pix.transfer.requested e pix.transfer.decided, abre os casos,
//	               e expõe a fila, a tela do caso e as ações do analista. Toda ação passa
//	               pelo OPA embutido (pacote analista.acoes, bundle do bundle-server).
//	               Fase 5: contexto do caso para os servidores MCP e saídas do agente.
//	               Fase 6: investigação do worker (idempotência), sinais oficiais para a
//	               política med.autonomia, resultado do MED do agente (med.requested) e
//	               contestação pelo analista.
package main

import (
	"context"
	"embed"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/metric"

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
	serviceName = "casos"
	version     = "0.6.0"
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
	db, err := dbx.FromVault(ctx, vc, config.String("VAULT_DB_SECRET", "casos-migrate/database"))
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
	db, err := dbx.FromVault(ctx, vc, config.String("VAULT_DB_SECRET", "casos/database"))
	if err != nil {
		return err
	}
	defer db.Close()
	signing, err := vc.KV(ctx, config.String("VAULT_SIGNING_SECRET", "casos/bundle-signing"))
	if err != nil {
		return err
	}
	issuer := config.MustString("OIDC_ISSUER")
	verifier, err := auth.NewVerifier(ctx, auth.Config{Issuer: issuer, JWKSURL: config.String("OIDC_JWKS_URL", ""),
		Audience: config.String("OIDC_AUDIENCE", "api-casos")})
	if err != nil {
		return err
	}
	// Token de serviço do client casos: baixar o bundle da política e pedir a legenda dos
	// tokens ao pseudonimizador (fase 5).
	svcHTTP, _, err := svcx.ServiceClient(ctx, vc, config.String("VAULT_KEYCLOAK_SECRET", "casos/keycloak"), issuer, 10*time.Second)
	if err != nil {
		return err
	}
	engine, err := opax.New(ctx, opax.DenyAll("analista.acoes"))
	if err != nil {
		return err
	}
	brokers := config.List("KAFKA_BROKERS", []string{"kafka:9092"})
	producer, err := kafkax.NewProducer(brokers)
	if err != nil {
		return err
	}
	defer producer.Close()
	consumer, err := kafkax.NewConsumer(kafkax.ConsumerConfig{
		Brokers: brokers, Group: config.String("KAFKA_GROUP", "casos"),
		Topics:       []string{"pix.transfer.requested", "pix.transfer.decided", "med.requested"},
		ResetToStart: true,
	})
	if err != nil {
		return err
	}
	defer consumer.Close()

	meter := otel.Meter(serviceName)
	opened, _ := meter.Int64Counter("cases.opened", metric.WithDescription("Casos abertos por decisão e segmento"))
	applied, _ := meter.Int64Counter("cases.projection.events", metric.WithDescription("Eventos aplicados à projeção"))
	proj := &Projector{DB: db, SLA: config.Duration("CASE_SLA", 24*time.Hour), opened: opened, applied: applied}

	errc := make(chan error, 4)
	go func() {
		errc <- engine.Follow(ctx, opax.BundleSource{URL: config.String("BUNDLE_URL", "http://politicas:8080/bundles/analista.tar.gz"),
			HTTP: svcHTTP, Key: signing["key"], Interval: config.Duration("BUNDLE_POLL", 5*time.Second)})
	}()
	go func() { errc <- consumer.Run(ctx, proj.Handle) }()
	relay := &outbox.Relay{DB: db, Producer: producer}
	go func() { errc <- relay.Run(ctx) }()

	api := &API{
		DB: db, OPA: engine,
		MEDURL:         config.String("MED_URL", "http://execucao-med:8080"),
		AuditURL:       config.String("AUDIT_URL", "http://audit:8080"),
		HTTP:           otelx.HTTPClient(15 * time.Second),
		FactsClients:   config.List("FACTS_CLIENTS", []string{"servico-med"}),
		ContextClients: config.List("CONTEXT_CLIENTS", []string{"mcp-casos", "mcp-clientes", "mcp-med"}),
		OutputClients:  config.List("OUTPUT_CLIENTS", []string{"mcp-casos"}),
		PseudoURL:      config.String("PSEUDO_URL", "http://pseudonimizador:8080"),
		SvcHTTP:        svcHTTP,
	}
	mux := http.NewServeMux()
	httpx.Health(mux, map[string]httpx.Check{
		"postgres": func(ctx context.Context) error { return db.Ping(ctx) },
		"kafka":    consumer.Ping,
		"politica": func(context.Context) error {
			if !engine.Loaded() {
				return errors.New("bundle analista ainda não carregado")
			}
			return nil
		},
	})
	api.Register(mux, verifier)
	srv := &http.Server{Addr: config.String("HTTP_ADDR", ":8080"), Handler: otelx.HTTPHandler(mux, serviceName),
		ReadHeaderTimeout: 5 * time.Second}
	go func() { errc <- svcx.Serve(ctx, srv) }()
	return <-errc
}
