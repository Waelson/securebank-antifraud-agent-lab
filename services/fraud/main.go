// Gateway do motor antifraude (fase 2): regras duras + feature store (Redis) + inferência
// do XGBoost (Python) + faixas por segmento, atrás do contrato do POST /fraud/evaluate, e
// publicação de fraud.evaluated (com o shadow_score do challenger, quando houver).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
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
	version     = "0.2.0"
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
	blocklist := map[string]bool{}
	for _, k := range config.List("FRAUD_BLOCKLIST", nil) {
		blocklist[k] = true
	}

	vc, err := svcx.VaultLogin(ctx)
	if err != nil {
		return err
	}
	issuer := config.MustString("OIDC_ISSUER")
	rs, err := vc.KV(ctx, config.String("VAULT_REDIS_SECRET", "fraud/redis"))
	if err != nil {
		return err
	}
	rdb := redis.NewClient(&redis.Options{
		Addr: rs["host"] + ":" + rs["port"], Password: rs["password"],
		ReadTimeout: config.Duration("FRAUD_REDIS_TIMEOUT", 30*time.Millisecond), DialTimeout: time.Second,
		PoolSize: 32, MinIdleConns: 4,
	})
	defer rdb.Close()
	mlTimeout := config.Duration("FRAUD_ML_TIMEOUT", 100*time.Millisecond)
	mlHTTP, _, err := svcx.ServiceClient(ctx, vc, config.String("VAULT_KEYCLOAK_SECRET", "fraud/keycloak"), issuer, mlTimeout)
	if err != nil {
		return err
	}
	ml := &MLClient{URL: config.String("ML_URL", "http://ml-inferencia:8080"), HTTP: mlHTTP}
	gw := &Gateway{Bands: bands, Blocklist: blocklist, State: RedisState{R: rdb}, ML: ml}
	go warmUp(ctx, ml)

	verifier, err := auth.NewVerifier(ctx, auth.Config{Issuer: issuer,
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
	scores, _ := meter.Float64Histogram("fraud.score", metric.WithDescription("Distribuição do score (champion)"),
		metric.WithExplicitBucketBoundaries(0.005, 0.01, 0.02, 0.05, 0.1, 0.2, 0.3, 0.5, 0.7, 0.9, 1))
	failures, _ := meter.Int64Counter("fraud.failures", metric.WithDescription("Avaliações sem resposta (o core assume NOT_EVALUATED)"))
	shadowDec, _ := meter.Int64Counter("fraud.shadow.decisions", metric.WithDescription("Decisão do challenger em shadow: igual ou diferente da do champion"))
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

	tracer := otel.Tracer(serviceName)
	mux := http.NewServeMux()
	httpx.Health(mux, map[string]httpx.Check{
		"kafka": producer.Ping,
		"redis": func(ctx context.Context) error { return rdb.Ping(ctx).Err() },
	})
	mux.Handle("POST /fraud/evaluate", verifier.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		c, _ := auth.FromContext(r.Context())
		if !slices.Contains(allowed, c.AuthorizedParty) {
			httpx.Error(w, http.StatusForbidden, "forbidden", "client não autorizado a pedir avaliação")
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<10))
		if err != nil {
			httpx.Error(w, http.StatusRequestEntityTooLarge, "invalid_request", "corpo grande demais")
			return
		}
		var req Request
		if err := json.Unmarshal(raw, &req); err != nil {
			httpx.Error(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		if req.TransferID == "" || req.CustomerID == "" || req.Destination.PixKey == "" || req.AmountCents < 1 || req.RequestedAt.IsZero() {
			httpx.Error(w, http.StatusBadRequest, "invalid_request", "transfer_id, customer_id, destination.pix_key, amount_cents e requested_at são obrigatórios")
			return
		}
		sctx, span := tracer.Start(r.Context(), "fraud.evaluate", trace.WithAttributes(attribute.String("transfer_id", req.TransferID)))
		res, err := gw.Evaluate(sctx, req, raw)
		if err != nil {
			kind := "model"
			if errors.Is(err, ErrState) {
				kind = "feature_store"
			}
			span.RecordError(err)
			span.SetStatus(codes.Error, kind)
			span.End()
			failures.Add(r.Context(), 1, metric.WithAttributes(attribute.String("kind", kind)))
			slog.Warn("avaliação sem resposta", "transfer_id", req.TransferID, "erro", err)
			httpx.Error(w, http.StatusServiceUnavailable, kind+"_unavailable", err.Error())
			return
		}
		span.SetAttributes(attribute.String("decision", res.Decision), attribute.Float64("score", res.Score),
			attribute.String("model_version", res.ModelVersion), attribute.String("policy_version", res.PolicyVersion))
		span.End()
		res.LatencyMs = float64(time.Since(start).Microseconds()) / 1000
		httpx.JSON(w, http.StatusOK, res)

		attrs := metric.WithAttributes(attribute.String("decision", res.Decision), attribute.String("segment", req.Segment),
			attribute.String("model_version", res.ModelVersion))
		evals.Add(r.Context(), 1, attrs)
		if res.ModelVersion != RulesModelVersion {
			scores.Record(r.Context(), res.Score, attrs)
		}
		if res.ShadowScore != nil {
			shadowDec.Add(r.Context(), 1, metric.WithAttributes(attribute.String("model_version", res.ShadowVersion),
				attribute.String("agree", strconv.FormatBool(res.ShadowDecision == res.Decision))))
		}
		env, err := kafkax.NewEnvelope(r.Context(), "fraud.evaluated", "1.0", serviceName, map[string]any{
			"transfer_id": res.TransferID, "segment": req.Segment, "score": res.Score, "decision": res.Decision,
			"reasons": res.Reasons, "rules_hit": res.RulesHit, "model_version": res.ModelVersion,
			"policy_version": res.PolicyVersion, "shadow_score": res.ShadowScore, "latency_ms": res.LatencyMs,
		})
		if err != nil {
			return
		}
		env.SimulationRunID = req.SimulationRunID
		env.Actor = &kafkax.Actor{Type: "service", ID: serviceName}
		pctx := trace.ContextWithSpanContext(context.Background(), trace.SpanContextFromContext(sctx))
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

// warmUp pede o primeiro token do Keycloak e abre a conexão com a inferência antes do
// tráfego: senão a primeira avaliação gastaria o orçamento de 150 ms nisso.
func warmUp(ctx context.Context, ml *MLClient) {
	for i := 0; i < 60 && ctx.Err() == nil; i++ {
		c, cancel := context.WithTimeout(ctx, 5*time.Second)
		req, _ := http.NewRequestWithContext(c, http.MethodGet, ml.URL+"/model", nil)
		client := *ml.HTTP
		client.Timeout = 5 * time.Second
		resp, err := client.Do(req)
		cancel()
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				slog.Info("inferência alcançada", "url", ml.URL)
				return
			}
		}
		time.Sleep(2 * time.Second)
	}
	slog.Warn("inferência ainda não respondeu; as avaliações vão sair NOT_EVALUATED até ela subir")
}
