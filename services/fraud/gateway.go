package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Gateway do motor antifraude (fase 2): regras duras, leitura da feature store (Redis),
// chamada à inferência (XGBoost calibrado) e faixas de score por segmento.
//
// Falhas: se o Redis ou a inferência não responderem a tempo, o gateway devolve erro e o
// core assume NOT_EVALUATED (sempre aprova, decisão do documento de arquitetura). A
// exceção são as regras duras, que não dependem de nada externo: chave marcada no DICT ou
// em lista de bloqueio bloqueia mesmo com o modelo fora do ar.

const RulesModelVersion = "regras-duras"

// Request é o corpo do POST /fraud/evaluate (contracts/openapi/fraud.openapi.yaml).
type Request struct {
	TransferID       string    `json:"transfer_id"`
	CustomerID       string    `json:"customer_id"`
	AccountID        string    `json:"account_id"`
	Segment          string    `json:"segment"`
	AmountCents      int64     `json:"amount_cents"`
	AccountCreatedAt time.Time `json:"account_created_at"`
	Destination      struct {
		PixKey       string     `json:"pix_key"`
		KeyType      string     `json:"key_type"`
		ISPB         string     `json:"ispb"`
		HolderType   string     `json:"holder_type"`
		KeyCreatedAt *time.Time `json:"key_created_at"`
		Flagged      bool       `json:"flagged"`
	} `json:"destination"`
	RequestedAt     time.Time `json:"requested_at"`
	SimulationRunID *string   `json:"simulation_run_id"`
}

// Reason é um motivo do score (TreeSHAP).
type Reason struct {
	Feature      string  `json:"feature"`
	Value        any     `json:"value"`
	Contribution float64 `json:"contribution"`
}

// Result é a avaliação.
type Result struct {
	TransferID     string   `json:"transfer_id"`
	Score          float64  `json:"score"`
	Decision       string   `json:"decision"`
	Reasons        []Reason `json:"reasons"`
	RulesHit       []string `json:"rules_hit"`
	ModelVersion   string   `json:"model_version"`
	PolicyVersion  string   `json:"policy_version"`
	LatencyMs      float64  `json:"latency_ms"`
	ShadowScore    *float64 `json:"-"`
	ShadowDecision string   `json:"-"`
	ShadowVersion  string   `json:"-"`
}

// Erros que viram 503 (o core assume NOT_EVALUATED).
var (
	ErrState = errors.New("feature store indisponível")
	ErrModel = errors.New("inferência indisponível")
)

type Gateway struct {
	Bands     *Bands
	Blocklist map[string]bool
	State     StateReader
	ML        Scorer
}

// Evaluate decide uma transação. raw é o corpo original, repassado à inferência sem
// mudança (o mesmo formato das linhas do dataset de treino).
func (g *Gateway) Evaluate(ctx context.Context, req Request, raw json.RawMessage) (Result, error) {
	res := Result{TransferID: req.TransferID, PolicyVersion: g.Bands.PolicyVersion, RulesHit: []string{}, Reasons: []Reason{}}
	if req.Destination.Flagged {
		res.RulesHit = append(res.RulesHit, "chave_marcada_dict")
	}
	if g.Blocklist[req.Destination.PixKey] {
		res.RulesHit = append(res.RulesHit, "chave_em_lista_de_bloqueio")
	}
	if len(res.RulesHit) > 0 {
		// Regra dura: decide na hora, sem modelo.
		res.Decision, res.Score, res.ModelVersion = "BLOCKED", 1, RulesModelVersion
		return res, nil
	}
	st, err := g.State.Read(ctx, req.CustomerID, req.Destination.PixKey)
	if err != nil {
		return res, fmt.Errorf("%w: %v", ErrState, err)
	}
	// Motivos só para o que sai do APPROVED (o corte flag do segmento).
	ml, err := g.ML.Score(ctx, raw, st, g.Bands.For(req.Segment).Flag)
	if err != nil {
		return res, fmt.Errorf("%w: %v", ErrModel, err)
	}
	res.Score, res.Reasons, res.ModelVersion = ml.Score, ml.Reasons, ml.ModelVersion
	res.Decision = g.Bands.Decide(req.Segment, ml.Score)
	if ml.Shadow != nil {
		s := ml.Shadow.Score
		res.ShadowScore, res.ShadowVersion = &s, ml.Shadow.ModelVersion
		res.ShadowDecision = g.Bands.Decide(req.Segment, s) // só para métrica: nunca decide
	}
	return res, nil
}
