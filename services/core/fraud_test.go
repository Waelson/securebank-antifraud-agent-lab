package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestFraudClientFallbacks(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
	}))
	defer slow.Close()
	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer broken.Close()
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"transfer_id": "x", "score": 0.93, "decision": "BLOCKED",
			"reasons": []any{}, "rules_hit": []string{"chave_marcada_dict"}, "model_version": "regras-v0.1", "policy_version": "faixas-v1"})
	}))
	defer ok.Close()
	closed := httptest.NewServer(http.NotFoundHandler())
	closedURL := closed.URL
	closed.Close()

	cases := []struct {
		name, url, decision, reason string
	}{
		{"lento demais: corte em 150 ms", slow.URL, DecisionNotEvaluated, "timeout"},
		{"erro 500", broken.URL, DecisionNotEvaluated, "error"},
		{"fora do ar", closedURL, DecisionNotEvaluated, "unavailable"},
		{"responde no prazo", ok.URL, DecisionBlocked, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fc := &FraudClient{URL: c.url, HTTP: http.DefaultClient, Timeout: 150 * time.Millisecond}
			start := time.Now()
			d := fc.Evaluate(t.Context(), EvaluateRequest{TransferID: "x"})
			if d.Decision != c.decision {
				t.Fatalf("decisão = %s, esperado %s", d.Decision, c.decision)
			}
			if c.reason != "" && (d.NotEvaluatedReason == nil || *d.NotEvaluatedReason != c.reason) {
				t.Fatalf("motivo = %v, esperado %s", d.NotEvaluatedReason, c.reason)
			}
			if time.Since(start) > 250*time.Millisecond {
				t.Fatalf("o corte em 150 ms não foi respeitado: %s", time.Since(start))
			}
		})
	}
}

func TestRequestHashIgnoresNothingRelevant(t *testing.T) {
	a := CreateTransferRequest{SourceAccountID: "a", DestinationPixKey: "k", AmountCents: 100}
	b := a
	b.AmountCents = 101
	if requestHash(a) == requestHash(b) {
		t.Fatal("corpos diferentes não podem ter o mesmo hash")
	}
	if requestHash(a) != requestHash(a) {
		t.Fatal("o hash precisa ser estável")
	}
}
