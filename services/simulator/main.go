// Simulador (Simulation Orchestrator): gera PIX Out pela API pública do core, com
// tráfego contínuo e cenários YAML, log ao vivo por SSE e placar.
//
//	simulator migrate  aplica as migrações (job simulator-migrate)
//	simulator serve    API do simulador (atrás do BFF)
//	simulator dataset  gera offline o dataset de treino do modelo (fase 2)
package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"
	_ "time/tzdata"

	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/auth"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/config"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/dbx"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/httpx"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/kafkax"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/otelx"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/svcx"
)

const (
	serviceName = "simulador"
	version     = "0.1.0"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

func main() {
	svcx.Main(serviceName, map[string]svcx.Command{"migrate": migrate, "serve": serve, "dataset": datasetCmd})
}

func migrate(ctx context.Context) error {
	vc, err := svcx.VaultLogin(ctx)
	if err != nil {
		return err
	}
	db, err := dbx.FromVault(ctx, vc, config.String("VAULT_DB_SECRET", "simulator-migrate/database"))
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
	// O simulador só existe em homologação: a flag bloqueia a subida em outro ambiente.
	if config.String("LAB_MODE", "false") != "true" {
		return errors.New("o simulador só roda com LAB_MODE=true (homologação)")
	}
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
	db, err := dbx.FromVault(ctx, vc, config.String("VAULT_DB_SECRET", "simulator/database"))
	if err != nil {
		return err
	}
	defer db.Close()
	issuer := config.MustString("OIDC_ISSUER")
	verifier, err := auth.NewVerifier(ctx, auth.Config{Issuer: issuer, JWKSURL: config.String("OIDC_JWKS_URL", ""),
		Audience: config.String("OIDC_AUDIENCE", "api-simulador")})
	if err != nil {
		return err
	}
	coreHTTP, _, err := svcx.ServiceClient(ctx, vc, config.String("VAULT_KEYCLOAK_SECRET", "simulator/keycloak"), issuer, 10*time.Second)
	if err != nil {
		return err
	}
	scenarios, err := LoadScenarios(config.String("SCENARIOS_DIR", ""))
	if err != nil {
		return err
	}
	loc, err := time.LoadLocation(config.String("SIM_TIMEZONE", "America/Sao_Paulo"))
	if err != nil {
		return err
	}
	brokers := config.List("KAFKA_BROKERS", []string{"kafka:9092"})
	producer, err := kafkax.NewProducer(brokers)
	if err != nil {
		return err
	}
	defer producer.Close()
	consumer, err := kafkax.NewConsumer(kafkax.ConsumerConfig{Brokers: brokers, Group: "simulador",
		Topics: []string{"pix.transfer.decided"}, DLQTopic: "dlq.simulator"})
	if err != nil {
		return err
	}
	defer consumer.Close()

	coreURL := config.String("CORE_URL", "http://core:8080")
	app := &App{
		DB: db, Store: &Store{DB: db}, Hub: NewHub(), Producer: producer, Scenarios: scenarios, Location: loc,
		Sender: &Sender{CoreURL: coreURL, HTTP: coreHTTP, JaegerURL: config.String("JAEGER_PUBLIC_URL", "http://localhost:16686")},
		Core:   &CoreLab{URL: coreURL, HTTP: coreHTTP},
		MaxTPS: float64(config.Int("SIM_MAX_TPS", 200)),
		runs:   map[string]*Run{},
	}
	if n, err := app.Store.FailOrphans(ctx); err == nil && n > 0 {
		slog.Warn("execuções interrompidas por reinício marcadas como failed", "quantidade", n)
	}
	// População inicial, para o laboratório já subir com contas.
	if n := config.Int("SIM_BOOTSTRAP_CUSTOMERS", 300); n > 0 {
		var count int
		if err := db.QueryRow(ctx, `SELECT count(*) FROM sim_accounts`).Scan(&count); err != nil {
			return err
		}
		if count == 0 {
			for attempt := 1; ; attempt++ {
				err = app.Generate(ctx, GenerateRequest{Customers: n, Seed: int64(config.Int("SIM_BOOTSTRAP_SEED", 1))})
				if err == nil || attempt >= 10 {
					break
				}
				slog.Warn("core ainda não aceitou a população inicial", "tentativa", attempt, "erro", err)
				time.Sleep(3 * time.Second)
			}
			if err != nil {
				return fmt.Errorf("população inicial: %w", err)
			}
		}
	}

	errc := make(chan error, 2)
	go func() {
		errc <- consumer.Run(ctx, func(ctx context.Context, m kafkax.Message) error {
			if m.Envelope.SimulationRunID == nil {
				return nil
			}
			var d struct {
				TransferID   string  `json:"transfer_id"`
				FinalStatus  string  `json:"final_status"`
				StepUpResult *string `json:"step_up_result"`
			}
			if err := json.Unmarshal(m.Envelope.Data, &d); err != nil {
				return fmt.Errorf("%w: %v", kafkax.ErrInvalid, err)
			}
			line, err := app.Store.UpdateFromEvent(ctx, d.TransferID, d.FinalStatus, d.StepUpResult)
			if err != nil || line == nil {
				return err
			}
			line.JaegerURL = app.Sender.JaegerURL + "/trace/" + line.TraceID
			app.Hub.Publish(line.RunID, "transfer", line)
			return nil
		})
	}()

	mux := http.NewServeMux()
	httpx.Health(mux, map[string]httpx.Check{
		"postgres": func(ctx context.Context) error { return db.Ping(ctx) },
		"kafka":    producer.Ping,
	})
	app.Register(mux, verifier)
	srv := &http.Server{Addr: config.String("HTTP_ADDR", ":8080"), Handler: otelx.HTTPHandler(mux, serviceName),
		ReadHeaderTimeout: 5 * time.Second}
	go func() { errc <- svcx.Serve(ctx, srv) }()
	err = <-errc
	app.mu.Lock()
	for _, r := range app.runs {
		r.Stop()
	}
	app.mu.Unlock()
	return err
}
