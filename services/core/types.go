package main

import (
	"encoding/json"
	"time"
)

// Estados e decisões (contracts/openapi/core.openapi.yaml).
const (
	StatusPendingEvaluation = "PENDING_EVALUATION"
	StatusPendingStepUp     = "PENDING_STEP_UP"
	StatusCompleted         = "COMPLETED"
	StatusRejected          = "REJECTED"

	DecisionApproved        = "APPROVED"
	DecisionApprovedFlagged = "APPROVED_FLAGGED"
	DecisionStepUp          = "STEP_UP"
	DecisionBlocked         = "BLOCKED"
	DecisionNotEvaluated    = "NOT_EVALUATED"

	ClearingAccountID = "00000000-0000-0000-0000-00000000c1ea"
	SecureBankISPB    = "99999999" // ISPB simulado do SecureBank
)

// Geo é a localização informada pelo canal.
type Geo struct {
	Lat float64 `json:"lat"`
	Lon float64 `json:"lon"`
}

// CreateTransferRequest é o corpo do POST /pix/transfers.
type CreateTransferRequest struct {
	SourceAccountID   string     `json:"source_account_id"`
	DestinationPixKey string     `json:"destination_pix_key"`
	AmountCents       int64      `json:"amount_cents"`
	Description       *string    `json:"description,omitempty"`
	DeviceID          *string    `json:"device_id,omitempty"`
	Geo               *Geo       `json:"geo,omitempty"`
	SimulationRunID   *string    `json:"simulation_run_id,omitempty"`
	ScenarioID        *string    `json:"scenario_id,omitempty"`
	SimulatedAt       *time.Time `json:"simulated_at,omitempty"`
}

// Reason é um motivo do score.
type Reason struct {
	Feature      string  `json:"feature"`
	Value        any     `json:"value,omitempty"`
	Contribution float64 `json:"contribution"`
}

// LedgerEntry é um lançamento do razão.
type LedgerEntry struct {
	EntryID     int64     `json:"entry_id"`
	AccountID   string    `json:"account_id"`
	Direction   string    `json:"direction"`
	AmountCents int64     `json:"amount_cents"`
	Kind        string    `json:"kind"`
	CreatedAt   time.Time `json:"created_at"`
}

// Transfer é a representação devolvida pela API.
type Transfer struct {
	TransferID         string          `json:"transfer_id"`
	Status             string          `json:"status"`
	Decision           *string         `json:"decision"`
	Score              *float64        `json:"score"`
	Reasons            json.RawMessage `json:"reasons"`
	RulesHit           json.RawMessage `json:"rules_hit"`
	ModelVersion       *string         `json:"model_version"`
	PolicyVersion      *string         `json:"policy_version"`
	NotEvaluatedReason *string         `json:"not_evaluated_reason"`
	FraudLatencyMs     *float64        `json:"fraud_latency_ms"`
	StepUpResult       *string         `json:"step_up_result"`
	StepUpExpiresAt    *time.Time      `json:"step_up_expires_at"`
	RejectionReason    *string         `json:"rejection_reason"`
	AmountCents        int64           `json:"amount_cents"`
	SourceAccountID    string          `json:"source_account_id"`
	CustomerID         string          `json:"customer_id"`
	DestinationPixKey  string          `json:"destination_pix_key"`
	DestinationISPB    string          `json:"-"`
	Segment            string          `json:"segment"`
	SettlementStatus   *string         `json:"settlement_status"`
	E2EID              *string         `json:"e2e_id"`
	SimulationRunID    *string         `json:"simulation_run_id"`
	ScenarioID         *string         `json:"scenario_id"`
	TraceID            string          `json:"trace_id"`
	RequestedAt        time.Time       `json:"requested_at"`
	CreatedAt          time.Time       `json:"created_at"`
	DecidedAt          *time.Time      `json:"decided_at"`
	Entries            []LedgerEntry   `json:"entries,omitempty"`
}

// Account é a conta com saldo e limites.
type Account struct {
	AccountID          string    `json:"account_id"`
	CustomerID         string    `json:"customer_id"`
	Segment            string    `json:"segment"`
	Status             string    `json:"status"`
	BalanceCents       int64     `json:"balance_cents"`
	ReservedCents      int64     `json:"reserved_cents"`
	AvailableCents     int64     `json:"available_cents"`
	DailyPixLimitCents int64     `json:"daily_pix_limit_cents"`
	DailyPixUsedCents  int64     `json:"daily_pix_used_cents"`
	CreatedAt          time.Time `json:"created_at"`
}

// FraudDecision é o que o core aplica depois da avaliação (ou do fallback).
type FraudDecision struct {
	Decision           string
	Score              *float64
	Reasons            []Reason
	RulesHit           []string
	ModelVersion       *string
	PolicyVersion      *string
	NotEvaluatedReason *string
	LatencyMs          float64
}

// BusinessError é uma recusa com código e status HTTP.
type BusinessError struct {
	Status  int
	Code    string
	Message string
}

func (e *BusinessError) Error() string { return e.Code + ": " + e.Message }

func ptr[T any](v T) *T { return &v }
