package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"

	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/kafkax"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/outbox"
)

// Decisões do antifraude que abrem caso. APPROVED e NOT_EVALUATED não abrem: o
// NOT_EVALUATED não é reavaliado (decisão do laboratório).
var openingDecisions = map[string]bool{"APPROVED_FLAGGED": true, "STEP_UP": true, "BLOCKED": true}

type requestedData struct {
	TransferID       string     `json:"transfer_id"`
	SourceAccountID  string     `json:"source_account_id"`
	CustomerID       string     `json:"customer_id"`
	Segment          string     `json:"segment"`
	DestinationKey   string     `json:"destination_pix_key"`
	AmountCents      int64      `json:"amount_cents"`
	DeviceID         *string    `json:"device_id"`
	RequestedAt      time.Time  `json:"requested_at"`
	AccountCreatedAt *time.Time `json:"account_created_at"`
	Destination      *struct {
		KeyType      string    `json:"key_type"`
		ISPB         string    `json:"ispb"`
		HolderType   string    `json:"holder_type"`
		KeyCreatedAt time.Time `json:"key_created_at"`
		Flagged      bool      `json:"flagged"`
	} `json:"destination"`
}

type decidedData struct {
	TransferID      string          `json:"transfer_id"`
	FinalStatus     string          `json:"final_status"`
	Decision        string          `json:"decision"`
	Score           *float64        `json:"score"`
	ModelVersion    *string         `json:"model_version"`
	PolicyVersion   *string         `json:"policy_version"`
	Reasons         json.RawMessage `json:"reasons"`
	RulesHit        json.RawMessage `json:"rules_hit"`
	Segment         string          `json:"segment"`
	AmountCents     int64           `json:"amount_cents"`
	SourceAccountID string          `json:"source_account_id"`
	CustomerID      string          `json:"customer_id"`
	StepUpResult    *string         `json:"step_up_result"`
}

// Priority é risco × valor: score × valor em reais. Sem score (regra dura), conta como 1.
func Priority(score *float64, amountCents int64) float64 {
	s := 1.0
	if score != nil {
		s = *score
	}
	return s * float64(amountCents) / 100
}

// Projector aplica os eventos do Kafka à base e abre os casos.
type Projector struct {
	DB      *pgxpool.Pool
	SLA     time.Duration
	opened  metric.Int64Counter
	applied metric.Int64Counter
}

func (p *Projector) Handle(ctx context.Context, m kafkax.Message) error {
	switch m.Envelope.EventType {
	case "pix.transfer.requested":
		var d requestedData
		if err := json.Unmarshal(m.Envelope.Data, &d); err != nil {
			return fmt.Errorf("%w: %v", kafkax.ErrInvalid, err)
		}
		return p.requested(ctx, d, m.Envelope)
	case "pix.transfer.decided":
		var d decidedData
		if err := json.Unmarshal(m.Envelope.Data, &d); err != nil {
			return fmt.Errorf("%w: %v", kafkax.ErrInvalid, err)
		}
		return p.decided(ctx, d, m.Envelope)
	case "med.requested": // fase 6: resultado da proposta de MED do agente
		var d medRequestedData
		if err := json.Unmarshal(m.Envelope.Data, &d); err != nil {
			return fmt.Errorf("%w: %v", kafkax.ErrInvalid, err)
		}
		return p.agentMED(ctx, d, m.Envelope)
	}
	return nil
}

func (p *Projector) requested(ctx context.Context, d requestedData, env kafkax.Envelope) error {
	var keyType, ispb, holder *string
	var keyCreated *time.Time
	var flagged *bool
	if d.Destination != nil {
		keyType, ispb, holder = &d.Destination.KeyType, &d.Destination.ISPB, &d.Destination.HolderType
		keyCreated, flagged = &d.Destination.KeyCreatedAt, &d.Destination.Flagged
	}
	_, err := p.DB.Exec(ctx, `
		INSERT INTO transfers (transfer_id, customer_id, account_id, segment, amount_cents, dest_pix_key, dest_key_type,
			dest_ispb, dest_holder_type, dest_key_created_at, dest_flagged, device_id, account_created_at, requested_at,
			simulation_run_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
		ON CONFLICT (transfer_id) DO UPDATE SET customer_id=EXCLUDED.customer_id, account_id=EXCLUDED.account_id,
			segment=EXCLUDED.segment, amount_cents=EXCLUDED.amount_cents, dest_pix_key=EXCLUDED.dest_pix_key,
			dest_key_type=EXCLUDED.dest_key_type, dest_ispb=EXCLUDED.dest_ispb, dest_holder_type=EXCLUDED.dest_holder_type,
			dest_key_created_at=EXCLUDED.dest_key_created_at, dest_flagged=EXCLUDED.dest_flagged,
			device_id=EXCLUDED.device_id, account_created_at=EXCLUDED.account_created_at,
			requested_at=EXCLUDED.requested_at, simulation_run_id=EXCLUDED.simulation_run_id`,
		d.TransferID, d.CustomerID, d.SourceAccountID, d.Segment, d.AmountCents, d.DestinationKey, keyType, ispb, holder,
		keyCreated, flagged, d.DeviceID, d.AccountCreatedAt, d.RequestedAt, env.SimulationRunID)
	if err == nil {
		p.applied.Add(ctx, 1, metric.WithAttributes(attribute.String("event.type", env.EventType)))
	}
	return err
}

func (p *Projector) decided(ctx context.Context, d decidedData, env kafkax.Envelope) error {
	trace.SpanFromContext(ctx).SetAttributes(attribute.String("transfer_id", d.TransferID))
	return pgx.BeginFunc(ctx, p.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			INSERT INTO transfers (transfer_id, customer_id, account_id, segment, amount_cents, decision, final_status, score,
				model_version, fraud_policy_version, reasons, rules_hit, step_up_result, decided_at, trace_id, simulation_run_id)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
			ON CONFLICT (transfer_id) DO UPDATE SET decision=EXCLUDED.decision, final_status=EXCLUDED.final_status,
				score=EXCLUDED.score, model_version=EXCLUDED.model_version, fraud_policy_version=EXCLUDED.fraud_policy_version,
				reasons=EXCLUDED.reasons, rules_hit=EXCLUDED.rules_hit, step_up_result=EXCLUDED.step_up_result,
				decided_at=EXCLUDED.decided_at, trace_id=EXCLUDED.trace_id`,
			d.TransferID, d.CustomerID, d.SourceAccountID, d.Segment, d.AmountCents, d.Decision, d.FinalStatus, d.Score,
			d.ModelVersion, d.PolicyVersion, jsonOr(d.Reasons, "[]"), jsonOr(d.RulesHit, "[]"), d.StepUpResult, env.OccurredAt,
			env.TraceID, env.SimulationRunID); err != nil {
			return err
		}
		p.applied.Add(ctx, 1, metric.WithAttributes(attribute.String("event.type", env.EventType)))
		if !openingDecisions[d.Decision] {
			return nil
		}
		prio := Priority(d.Score, d.AmountCents)
		var caseID string
		var seq int64
		var sla time.Time
		err := tx.QueryRow(ctx, `
			INSERT INTO cases (transfer_id, customer_id, segment, amount_cents, decision, final_status, score, model_version,
				fraud_policy_version, priority, trace_id, sla_due_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11, now() + $12::interval)
			ON CONFLICT (transfer_id) DO NOTHING
			RETURNING case_id, case_seq, sla_due_at`,
			d.TransferID, d.CustomerID, d.Segment, d.AmountCents, d.Decision, d.FinalStatus, d.Score, d.ModelVersion,
			d.PolicyVersion, prio, env.TraceID, fmt.Sprintf("%d seconds", int(p.SLA.Seconds()))).Scan(&caseID, &seq, &sla)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil // reentrega: o caso já existe
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO case_events (case_id, action, actor, detail) VALUES ($1, 'opened', 'casos', $2)`,
			caseID, map[string]any{"decision": d.Decision, "score": d.Score}); err != nil {
			return err
		}
		ev, err := kafkax.NewEnvelope(ctx, "case.opened", "1.0", serviceName, map[string]any{
			"case_id": caseID, "case_number": caseNumber(seq), "transfer_id": d.TransferID, "customer_id": d.CustomerID,
			"segment": d.Segment, "decision": d.Decision, "final_status": d.FinalStatus, "score": d.Score,
			"model_version": d.ModelVersion, "policy_version": d.PolicyVersion, "reasons": rawOr(d.Reasons),
			"rules_hit": rawOr(d.RulesHit), "amount_cents": d.AmountCents, "priority": prio, "sla_due_at": sla.UTC(),
		})
		if err != nil {
			return err
		}
		ev.SimulationRunID = env.SimulationRunID
		ev.Actor = &kafkax.Actor{Type: "service", ID: serviceName}
		if err := outbox.Write(ctx, tx, "case.opened", caseID, ev); err != nil {
			return err
		}
		p.opened.Add(ctx, 1, metric.WithAttributes(attribute.String("decision", d.Decision), attribute.String("segment", d.Segment)))
		slog.Debug("caso aberto", "case_id", caseID, "transfer_id", d.TransferID, "decision", d.Decision)
		return nil
	})
}

func caseNumber(seq int64) string { return fmt.Sprintf("FR-%06d", seq) }

func jsonOr(raw json.RawMessage, def string) string {
	if len(raw) == 0 || string(raw) == "null" {
		return def
	}
	return string(raw)
}

func rawOr(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 || string(raw) == "null" {
		return json.RawMessage("[]")
	}
	return raw
}
