// Package httpx traz utilidades HTTP comuns: JSON, erros e health checks.
package httpx

import (
	"context"
	"encoding/json"
	"net/http"
	"time"
)

// JSON escreve um corpo JSON com o status informado.
func JSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// Error escreve um erro no formato {"error": "...", "message": "..."}.
func Error(w http.ResponseWriter, status int, code, msg string) {
	JSON(w, status, map[string]string{"error": code, "message": msg})
}

// Check é uma verificação de prontidão (banco, Kafka...).
type Check func(ctx context.Context) error

// Health registra /healthz (vivo) e /readyz (dependências prontas).
func Health(mux *http.ServeMux, checks map[string]Check) {
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		JSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		res := map[string]string{}
		status := http.StatusOK
		for name, c := range checks {
			if err := c(ctx); err != nil {
				res[name] = err.Error()
				status = http.StatusServiceUnavailable
			} else {
				res[name] = "ok"
			}
		}
		JSON(w, status, res)
	})
}

// DecodeJSON lê um corpo JSON de até maxBytes, recusando campos desconhecidos. Em caso de
// erro já responde 400 e devolve false.
func DecodeJSON(w http.ResponseWriter, r *http.Request, v any, maxBytes int64) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		Error(w, http.StatusBadRequest, "invalid_request", "corpo inválido: "+err.Error())
		return false
	}
	return true
}
