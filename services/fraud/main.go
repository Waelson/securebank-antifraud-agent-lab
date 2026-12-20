// Motor antifraude provisório (fase 1): regras rígidas e score por regras, com o
// contrato final do POST /fraud/evaluate e publicação de fraud.evaluated.
package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"time"
	_ "time/tzdata"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"

	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/auth"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/config"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/httpx"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/kafkax"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/otelx"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/svcx"
)

const (
	serviceName = "antifraude"
	version     = "0.1.0"
)

func main() { svcx.Main(serviceName, map[string]svcx.Command{"serve": serve}) }

type published struct {
	ctx context.Context
	env kafkax.Envelope
	key string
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

	var bandsRaw []byte
	if p := config.String("FRAUD_BANDS_FILE", ""); p != "" {
		if bandsRaw, err = os.ReadFile(p); err != nil {
			return err
		}
	}
	bands, err := LoadBands(bandsRaw)
	if err != nil {
		return err
	}
	loc, err := time.LoadLocation(config.String("FRAUD_TIMEZONE", "America/Sao_Paulo"))
	if err != nil {
		return err
	}
	engine := NewEngine(bands, config.List("FRAUD_BLOCKLIST", nil), loc)

	verifier, err := auth.NewVerifier(ctx, auth.Config{Issuer: config.MustString("OIDC_ISSUER"),
		JWKSURL: config.String("OIDC_JWKS_URL", ""), Audience: config.String("OIDC_AUDIENCE", "api-fraude")})
	if err != nil {
		return err
	}
	allowed := config.List("FRAUD_ALLOWED_CLIENTS", []string{"core"})

	producer, err := kafkax.NewProducer(config.List("KAFKA_BROKERS", []string{"kafka:9092"}))
	if err != nil {
		return err
	}
	defer producer.Close()

	meter := otel.Meter(serviceName)
	evals, _ := meter.Int64Counter("fraud.evaluations", metric.WithDescription("Avaliações por decisão e segmento"))
	scores, _ := meter.Float64Histogram("fraud.score", metric.WithDescription("Distribuição do score"),
		metric.WithExplicitBucketBoundaries(0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1))
	dropped, _ := meter.Int64Counter("fraud.events.dropped", metric.WithDescription("fraud.evaluated descartados com a fila cheia"))

	// A publicação não entra no tempo de resposta: fila com alguns publicadores.
	queue := make(chan published, config.Int("FRAUD_PUBLISH_QUEUE", 10_000))
	for range config.Int("FRAUD_PUBLISHERS", 4) {
		go func() {
			for p := range queue {
				if err := producer.Publish(p.ctx, "fraud.evaluated", p.key, p.env); err != nil {
					slog.Error("publicar fraud.evaluated", "erro", err, "transfer_id", p.key)
				}
			}
		}()
	}
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				c, p := engine.Prune(8 * 24 * time.Hour)
				slog.Info("estado do motor", "clientes", c, "recebedores", p)
			}
		}
	}()

	tracer := otel.Tracer(serviceName)
	mux := http.NewServeMux()
	httpx.Health(mux, map[string]httpx.Check{"kafka": producer.Ping})
	mux.Handle("POST /fraud/evaluate", verifier.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		c, _ := auth.FromContext(r.Context())
		if !slices.Contains(allowed, c.AuthorizedParty) {
			httpx.Error(w, http.StatusForbidden, "forbidden", "client não autorizado a pedir avaliação")
			return
		}
		var req Request
		if !httpx.DecodeJSON(w, r, &req, 16<<10) {
			return
		}
		if req.TransferID == "" || req.CustomerID == "" || req.Destination.PixKey == "" || req.AmountCents < 1 || req.RequestedAt.IsZero() {
			httpx.Error(w, http.StatusBadRequest, "invalid_request", "transfer_id, customer_id, destination.pix_key, amount_cents e requested_at são obrigatórios")
			return
		}
		_, span := tracer.Start(r.Context(), "fraud.rules_and_score")
		res := engine.Evaluate(req)
		span.SetAttributes(attribute.String("transfer_id", req.TransferID), attribute.String("decision", res.Decision),
			attribute.Float64("score", res.Score), attribute.String("model_version", res.ModelVersion),
			attribute.String("policy_version", res.PolicyVersion))
		span.End()
		res.LatencyMs = float64(time.Since(start).Microseconds()) / 1000
		httpx.JSON(w, http.StatusOK, res)

		attrs := metric.WithAttributes(attribute.String("decision", res.Decision), attribute.String("segment", req.Segment))
		evals.Add(r.Context(), 1, attrs)
		scores.Record(r.Context(), res.Score, attrs)
		env, err := kafkax.NewEnvelope(r.Context(), "fraud.evaluated", "1.0", serviceName, map[string]any{
			"transfer_id": res.TransferID, "segment": req.Segment, "score": res.Score, "decision": res.Decision,
			"reasons": res.Reasons, "rules_hit": res.RulesHit, "model_version": res.ModelVersion,
			"policy_version": res.PolicyVersion, "shadow_score": nil, "latency_ms": res.LatencyMs,
		})
		if err != nil {
			return
		}
		env.SimulationRunID = req.SimulationRunID
		env.Actor = &kafkax.Actor{Type: "service", ID: serviceName}
		pctx := trace.ContextWithSpanContext(context.Background(), trace.SpanContextFromContext(r.Context()))
		select {
		case queue <- published{ctx: pctx, env: env, key: res.TransferID}:
		default:
			dropped.Add(r.Context(), 1)
		}
	})))
	srv := &http.Server{Addr: config.String("HTTP_ADDR", ":8080"), Handler: otelx.HTTPHandler(mux, serviceName),
		ReadHeaderTimeout: 5 * time.Second}
	err = svcx.Serve(ctx, srv)
	close(queue)
	return err
}
