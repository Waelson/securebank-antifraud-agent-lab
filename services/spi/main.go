// SPI/BACEN simulado: liquidação e devolução dos PIX Out. Na fase 3 o serviço de
// execução do MED também chama este serviço.
package main

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"

	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/auth"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/config"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/httpx"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/otelx"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/svcx"
)

const (
	serviceName = "spi"
	version     = "0.1.0"
)

func main() { svcx.Main(serviceName, map[string]svcx.Command{"serve": serve}) }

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
	verifier, err := auth.NewVerifier(ctx, auth.Config{Issuer: config.MustString("OIDC_ISSUER"),
		JWKSURL: config.String("OIDC_JWKS_URL", ""), Audience: config.String("OIDC_AUDIENCE", "api-spi")})
	if err != nil {
		return err
	}
	allowed := config.List("SPI_ALLOWED_CLIENTS", []string{"core", "servico-med"})
	returnRate := 0.002
	if v := config.Int("SPI_RETURN_PER_MILLE", 2); v >= 0 {
		returnRate = float64(v) / 1000
	}
	ledger := NewLedger(returnRate, uint64(config.Int("SPI_SEED", 7)), config.Int("SPI_MAX_SETTLEMENTS", 200_000))
	settled, _ := otel.Meter(serviceName).Int64Counter("spi.settlements", metric.WithDescription("Liquidações por resultado"))
	latency := config.Duration("SPI_LATENCY", 20*time.Millisecond)

	guard := func(h http.HandlerFunc) http.Handler {
		return verifier.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c, _ := auth.FromContext(r.Context())
			if !slices.Contains(allowed, c.AuthorizedParty) {
				httpx.Error(w, http.StatusForbidden, "forbidden", "client não autorizado no SPI")
				return
			}
			h(w, r)
		}))
	}

	mux := http.NewServeMux()
	httpx.Health(mux, nil)
	mux.Handle("POST /spi/settlements", guard(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			TransferID  string `json:"transfer_id"`
			AmountCents int64  `json:"amount_cents"`
			PayerISPB   string `json:"payer_ispb"`
			PayeeISPB   string `json:"payee_ispb"`
			PayeePixKey string `json:"payee_pix_key"`
		}
		if !httpx.DecodeJSON(w, r, &body, 4<<10) {
			return
		}
		if body.TransferID == "" || body.AmountCents < 1 || body.PayeePixKey == "" {
			httpx.Error(w, http.StatusBadRequest, "invalid_request", "transfer_id, amount_cents e payee_pix_key são obrigatórios")
			return
		}
		time.Sleep(latency) // ida e volta simulada ao BACEN
		s := ledger.Settle(body.TransferID, body.AmountCents, body.PayeeISPB)
		trace.SpanFromContext(r.Context()).SetAttributes(attribute.String("transfer_id", s.TransferID))
		settled.Add(r.Context(), 1, metric.WithAttributes(attribute.String("status", s.Status)))
		httpx.JSON(w, http.StatusOK, s)
	}))
	mux.Handle("GET /spi/settlements/{e2e_id}", guard(func(w http.ResponseWriter, r *http.Request) {
		s, ok := ledger.Get(r.PathValue("e2e_id"))
		if !ok {
			httpx.Error(w, http.StatusNotFound, "not_found", ErrNotFound.Error())
			return
		}
		httpx.JSON(w, http.StatusOK, s)
	}))
	mux.Handle("POST /spi/settlements/{e2e_id}/returns", guard(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			AmountCents int64  `json:"amount_cents"`
			Reason      string `json:"reason"`
		}
		if !httpx.DecodeJSON(w, r, &body, 1<<10) {
			return
		}
		s, err := ledger.Return(r.PathValue("e2e_id"), body.AmountCents, body.Reason)
		switch {
		case errors.Is(err, ErrNotFound):
			httpx.Error(w, http.StatusNotFound, "not_found", err.Error())
		case errors.Is(err, ErrOverReturn):
			httpx.Error(w, http.StatusUnprocessableEntity, "over_return", err.Error())
		case err != nil:
			httpx.Error(w, http.StatusBadRequest, "invalid_request", err.Error())
		default:
			httpx.JSON(w, http.StatusOK, s)
		}
	}))
	srv := &http.Server{Addr: config.String("HTTP_ADDR", ":8080"), Handler: otelx.HTTPHandler(mux, serviceName),
		ReadHeaderTimeout: 5 * time.Second}
	return svcx.Serve(ctx, srv)
}
