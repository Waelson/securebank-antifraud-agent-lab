package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"time"
)

// FraudClient chama POST /fraud/evaluate com corte em Timeout. Qualquer falha vira
// NOT_EVALUATED: o core sempre aprova, sem reavaliação posterior.
type FraudClient struct {
	URL     string
	HTTP    *http.Client
	Timeout time.Duration
}

// EvaluateRequest segue contracts/openapi/fraud.openapi.yaml.
type EvaluateRequest struct {
	TransferID       string         `json:"transfer_id"`
	CustomerID       string         `json:"customer_id"`
	AccountID        string         `json:"account_id"`
	Segment          string         `json:"segment"`
	AmountCents      int64          `json:"amount_cents"`
	AccountCreatedAt time.Time      `json:"account_created_at"`
	Destination      map[string]any `json:"destination"`
	Device           map[string]any `json:"device"`
	Geo              *Geo           `json:"geo"`
	RequestedAt      time.Time      `json:"requested_at"`
	SimulationRunID  *string        `json:"simulation_run_id"`
}

type evaluateResponse struct {
	TransferID    string   `json:"transfer_id"`
	Score         float64  `json:"score"`
	Decision      string   `json:"decision"`
	Reasons       []Reason `json:"reasons"`
	RulesHit      []string `json:"rules_hit"`
	ModelVersion  string   `json:"model_version"`
	PolicyVersion string   `json:"policy_version"`
}

// Evaluate nunca devolve erro: devolve a decisão do motor ou o fallback.
func (c *FraudClient) Evaluate(ctx context.Context, req EvaluateRequest) FraudDecision {
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	d, reason := c.call(ctx, req)
	elapsed := float64(time.Since(start).Microseconds()) / 1000
	if reason != "" {
		return FraudDecision{Decision: DecisionNotEvaluated, NotEvaluatedReason: &reason, LatencyMs: elapsed,
			Reasons: []Reason{}, RulesHit: []string{}}
	}
	d.LatencyMs = elapsed
	return d
}

func (c *FraudClient) call(ctx context.Context, req EvaluateRequest) (FraudDecision, string) {
	body, _ := json.Marshal(req)
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL+"/fraud/evaluate", bytes.NewReader(body))
	if err != nil {
		return FraudDecision{}, "error"
	}
	hr.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(hr)
	if err != nil {
		return FraudDecision{}, classify(ctx, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return FraudDecision{}, "error"
	}
	var r evaluateResponse
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return FraudDecision{}, classify(ctx, err)
	}
	switch r.Decision {
	case DecisionApproved, DecisionApprovedFlagged, DecisionStepUp, DecisionBlocked:
	default:
		return FraudDecision{}, "error"
	}
	if r.Reasons == nil {
		r.Reasons = []Reason{}
	}
	if r.RulesHit == nil {
		r.RulesHit = []string{}
	}
	return FraudDecision{
		Decision: r.Decision, Score: &r.Score, Reasons: r.Reasons, RulesHit: r.RulesHit,
		ModelVersion: &r.ModelVersion, PolicyVersion: &r.PolicyVersion,
	}, ""
}

func classify(ctx context.Context, err error) string {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	var oe *net.OpError
	if errors.As(err, &oe) {
		return "unavailable"
	}
	var de *net.DNSError
	if errors.As(err, &de) {
		return "unavailable" // container do antifraude parado: o nome some do DNS do compose
	}
	return "error"
}
