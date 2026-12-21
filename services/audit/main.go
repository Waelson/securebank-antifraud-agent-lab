// Serviço de auditoria centralizada.
//
//	audit migrate  aplica as migrações com o usuário dono (job audit-migrate)
//	audit serve    consome os eventos do Kafka, grava a trilha com hash encadeado e expõe
//	               GET /audit/records e GET /audit/verify (só leitura, papel auditor)
//
// Credenciais do banco vêm do Vault (AppRole). Nenhum segredo vem do ambiente.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/auth"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/config"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/dbx"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/httpx"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/kafkax"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/otelx"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/vaultx"
)

const (
	serviceName = "auditoria"
	version     = "0.1.0"
)

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)).With("service", serviceName))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cmd := "serve"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	var err error
	switch cmd {
	case "migrate":
		err = migrate(ctx)
	case "serve":
		err = serve(ctx)
	case "healthcheck": // usado pelo healthcheck do compose (imagem distroless, sem curl)
		err = healthcheck(ctx)
	default:
		err = fmt.Errorf("comando desconhecido: %s (use migrate ou serve)", cmd)
	}
	if err != nil && !errors.Is(err, context.Canceled) {
		slog.Error("encerrando com erro", "erro", err)
		os.Exit(1)
	}
}

func healthcheck(ctx context.Context) error {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1"+config.String("HTTP_ADDR", ":8080")+"/readyz", nil)
	resp, err := (&http.Client{Timeout: 2 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("readyz: %d", resp.StatusCode)
	}
	return nil
}

func vaultLogin(ctx context.Context) (*vaultx.Client, error) {
	return vaultx.Login(ctx, vaultx.Config{
		Addr:       config.String("VAULT_ADDR", "http://vault:8200"),
		AppRoleDir: config.String("VAULT_APPROLE_DIR", "/vault/approle"),
	})
}

func migrate(ctx context.Context) error {
	vc, err := vaultLogin(ctx)
	if err != nil {
		return err
	}
	db, err := dbx.FromVault(ctx, vc, config.String("VAULT_DB_SECRET", "audit-migrate/database"))
	if err != nil {
		return err
	}
	defer db.Close()
	applied, err := Migrate(ctx, db)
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

	vc, err := vaultLogin(ctx)
	if err != nil {
		return err
	}
	db, err := dbx.FromVault(ctx, vc, config.String("VAULT_DB_SECRET", "audit/database"))
	if err != nil {
		return err
	}
	defer db.Close()
	store := &Store{db: db}

	verifier, err := auth.NewVerifier(ctx, auth.Config{
		Issuer:   config.MustString("OIDC_ISSUER"),
		JWKSURL:  config.String("OIDC_JWKS_URL", ""),
		Audience: config.String("OIDC_AUDIENCE", "api-auditoria"),
	})
	if err != nil {
		return err
	}

	brokers := config.List("KAFKA_BROKERS", []string{"kafka:9092"})
	consumer, err := kafkax.NewConsumer(kafkax.ConsumerConfig{
		Brokers:      brokers,
		Group:        "auditoria",
		Topics:       []string{config.String("AUDIT_TOPICS_REGEX", `^(platform|pix|fraud|case|med|policy|agent|simulation)\..+`)},
		TopicsRegex:  true,
		DLQTopic:     "dlq.audit",
		ResetToStart: true,
	})
	if err != nil {
		return err
	}
	defer consumer.Close()

	meter := otel.Meter("auditoria")
	recorded, _ := meter.Int64Counter("audit.records", metric.WithDescription("Registros incluídos na trilha"))
	chainOK, _ := meter.Int64Gauge("audit.chain.ok", metric.WithDescription("1 se a última verificação da cadeia passou"))

	errc := make(chan error, 3)
	go func() {
		errc <- consumer.Run(ctx, func(ctx context.Context, m kafkax.Message) error {
			r := FromMessage(m)
			ok, err := store.Append(ctx, r)
			if err != nil {
				return err
			}
			if ok {
				recorded.Add(ctx, 1, metric.WithAttributes(attribute.String("event.type", r.EventType)))
				slog.Info("registro incluído", "seq", r.Seq, "event_type", r.EventType, "trace_id", r.TraceID, "hash", r.Hash)
			}
			return nil
		})
	}()

	go func() {
		verify := func() {
			res, err := store.Verify(ctx, 1, 0)
			switch {
			case err != nil:
				slog.Error("verificação periódica falhou", "erro", err)
			case res.OK:
				chainOK.Record(ctx, 1)
				slog.Info("cadeia íntegra", "registros", res.Checked)
			default:
				chainOK.Record(ctx, 0)
				slog.Error("CADEIA DE AUDITORIA QUEBRADA", "seq", *res.FirstBrokenSeq, "motivo", res.Reason)
			}
		}
		verify()
		t := time.NewTicker(config.Duration("AUDIT_VERIFY_INTERVAL", 5*time.Minute))
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				verify()
			}
		}
	}()

	mux := http.NewServeMux()
	httpx.Health(mux, map[string]httpx.Check{
		"postgres": func(ctx context.Context) error { return db.Ping(ctx) },
		"kafka":    consumer.Ping,
	})
	protect := verifier.Middleware("auditor")
	// Fase 3: quem analisa casos lê a trilha de um caso ou de uma transferência (a tela do
	// caso). A consulta livre, a contagem e a verificação da cadeia continuam só do auditor.
	caseReaders := []string{"analista_n1", "analista_n2", "supervisor", "gestor_risco"}
	records := verifier.Middleware(append([]string{"auditor"}, caseReaders...)...)
	mux.Handle("GET /audit/records", records(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if c, _ := auth.FromContext(r.Context()); !c.HasRole("auditor") && q.Get("case_id") == "" && q.Get("transfer_id") == "" {
			httpx.Error(w, http.StatusForbidden, "forbidden", "sem o papel auditor, filtre por case_id ou transfer_id")
			return
		}
		limit, _ := strconv.Atoi(q.Get("limit"))
		if limit <= 0 || limit > 1000 {
			limit = 100
		}
		after, _ := strconv.ParseInt(q.Get("after_seq"), 10, 64)
		recs, err := store.Query(r.Context(), Filter{
			TraceID: q.Get("trace_id"), CaseID: q.Get("case_id"), Actor: q.Get("actor"),
			EventType: q.Get("event_type"), SimulationRunID: q.Get("simulation_run_id"),
			TransferID: q.Get("transfer_id"), AfterSeq: after, Limit: limit,
		})
		if err != nil {
			httpx.Error(w, http.StatusInternalServerError, "internal", err.Error())
			return
		}
		httpx.JSON(w, http.StatusOK, map[string]any{"records": recs, "count": len(recs)})
	})))
	mux.Handle("GET /audit/count", protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		n, err := store.Count(r.Context(), Filter{
			TraceID: q.Get("trace_id"), CaseID: q.Get("case_id"), Actor: q.Get("actor"),
			EventType: q.Get("event_type"), SimulationRunID: q.Get("simulation_run_id"), TransferID: q.Get("transfer_id"),
		})
		if err != nil {
			httpx.Error(w, http.StatusInternalServerError, "internal", err.Error())
			return
		}
		httpx.JSON(w, http.StatusOK, map[string]any{"count": n})
	})))
	mux.Handle("GET /audit/verify", protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		from, _ := strconv.ParseInt(r.URL.Query().Get("from_seq"), 10, 64)
		to, _ := strconv.ParseInt(r.URL.Query().Get("to_seq"), 10, 64)
		res, err := store.Verify(r.Context(), from, to)
		if err != nil {
			httpx.Error(w, http.StatusInternalServerError, "internal", err.Error())
			return
		}
		httpx.JSON(w, http.StatusOK, res)
	})))

	srv := &http.Server{
		Addr:              config.String("HTTP_ADDR", ":8080"),
		Handler:           otelx.HTTPHandler(mux, serviceName),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		slog.Info("API de auditoria no ar", "addr", srv.Addr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errc <- err
		}
	}()

	select {
	case <-ctx.Done():
	case err = <-errc:
	}
	c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(c)
	return err
}
