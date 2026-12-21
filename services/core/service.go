package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"

	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/kafkax"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/otelx"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/outbox"
)

var tracer = otel.Tracer("core")

// Service concentra as regras do core.
type Service struct {
	DB        *pgxpool.Pool
	Fraud     *FraudClient
	StepUpTTL time.Duration
	Location  *time.Location
	decisions metric.Int64Counter
	fraudLat  metric.Float64Histogram
	onSettle  chan struct{}
}

func (s *Service) initMetrics() {
	m := otel.Meter("core")
	s.decisions, _ = m.Int64Counter("core.pix.decisions", metric.WithDescription("PIX Out decididos, por decisão e estado"))
	s.fraudLat, _ = m.Float64Histogram("core.fraud.latency", metric.WithUnit("ms"),
		metric.WithDescription("Tempo da chamada ao antifraude visto pelo core"),
		metric.WithExplicitBucketBoundaries(1, 2, 5, 10, 20, 50, 100, 150, 200, 500))
	s.onSettle = make(chan struct{}, 1)
}

// requestHash identifica o corpo do pedido para conferir a repetição do Idempotency-Key.
func requestHash(req CreateTransferRequest) string {
	raw, _ := json.Marshal(req)
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

// CreateResult é o que o handler devolve.
type CreateResult struct {
	Transfer *Transfer
	Status   int
	Replayed bool
	Body     json.RawMessage // resposta guardada de uma recusa anterior
}

// reservation guarda o que a avaliação precisa, lido na mesma transação da reserva.
type reservation struct {
	t                Transfer
	accountCreatedAt time.Time
	destination      map[string]any
}

// Create executa o POST /pix/transfers.
func (s *Service) Create(ctx context.Context, clientID, idemKey string, req CreateTransferRequest, requestedAt time.Time) (*CreateResult, error) {
	hash := requestHash(req)
	var res *CreateResult
	var resv *reservation
	err := pgx.BeginFunc(ctx, s.DB, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `INSERT INTO idempotency_keys (client_id, idem_key, request_hash) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING`,
			clientID, idemKey, hash)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			res, err = s.replay(ctx, tx, clientID, idemKey, hash)
			return err
		}
		resv, err = s.reserve(ctx, tx, clientID, req, requestedAt)
		var be *BusinessError
		if errors.As(err, &be) {
			body, _ := json.Marshal(map[string]string{"error": be.Code, "message": be.Message})
			res = &CreateResult{Status: be.Status, Body: body}
			_, err = tx.Exec(ctx, `UPDATE idempotency_keys SET status_code=$3, response=$4 WHERE client_id=$1 AND idem_key=$2`,
				clientID, idemKey, be.Status, body)
			return err
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE idempotency_keys SET transfer_id=$3 WHERE client_id=$1 AND idem_key=$2`,
			clientID, idemKey, resv.t.TransferID)
		return err
	})
	if err != nil || res != nil {
		return res, err
	}

	span := trace.SpanFromContext(ctx)
	span.SetAttributes(attribute.String("transfer_id", resv.t.TransferID))

	d := s.Fraud.Evaluate(ctx, EvaluateRequest{
		TransferID: resv.t.TransferID, CustomerID: resv.t.CustomerID, AccountID: resv.t.SourceAccountID,
		Segment: resv.t.Segment, AmountCents: resv.t.AmountCents, AccountCreatedAt: resv.accountCreatedAt,
		Destination: resv.destination, Device: map[string]any{"id": req.DeviceID}, Geo: req.Geo,
		RequestedAt: resv.t.RequestedAt, SimulationRunID: resv.t.SimulationRunID,
	})
	s.fraudLat.Record(ctx, d.LatencyMs, metric.WithAttributes(attribute.String("decision", d.Decision)))

	t, err := s.finalize(ctx, resv.t.TransferID, d)
	if err != nil {
		return nil, err
	}
	span.SetAttributes(attribute.String("decision", deref(t.Decision)))
	return &CreateResult{Transfer: t, Status: http.StatusCreated}, nil
}

func (s *Service) replay(ctx context.Context, tx pgx.Tx, clientID, idemKey, hash string) (*CreateResult, error) {
	var storedHash string
	var transferID *string
	var status *int
	var body []byte
	err := tx.QueryRow(ctx, `SELECT request_hash, transfer_id::text, status_code, response FROM idempotency_keys
		WHERE client_id=$1 AND idem_key=$2`, clientID, idemKey).Scan(&storedHash, &transferID, &status, &body)
	if err != nil {
		return nil, err
	}
	conflict := func(st int, code, msg string) *CreateResult {
		b, _ := json.Marshal(map[string]string{"error": code, "message": msg})
		return &CreateResult{Status: st, Body: b, Replayed: true}
	}
	switch {
	case storedHash != hash:
		return conflict(http.StatusUnprocessableEntity, "idempotency_key_reused", "Idempotency-Key já usado com outro corpo"), nil
	case status != nil:
		return &CreateResult{Status: *status, Body: body, Replayed: true}, nil
	case transferID == nil:
		return conflict(http.StatusConflict, "in_progress", "Idempotency-Key ainda em processamento"), nil
	}
	t, err := getTransfer(ctx, tx, *transferID, false)
	if err != nil {
		return nil, err
	}
	if t.Status == StatusPendingEvaluation {
		return conflict(http.StatusConflict, "in_progress", "transferência ainda em avaliação"), nil
	}
	return &CreateResult{Transfer: t, Status: http.StatusOK, Replayed: true}, nil
}

func (s *Service) reserve(ctx context.Context, tx pgx.Tx, clientID string, req CreateTransferRequest, requestedAt time.Time) (*reservation, error) {
	ctx, span := tracer.Start(ctx, "core.validate_and_reserve")
	defer span.End()

	var r reservation
	t := &r.t
	var status string
	var balance, reserved, limit int64
	err := tx.QueryRow(ctx, `
		SELECT a.account_id, a.customer_id, a.status, a.balance_cents, a.reserved_cents, a.daily_pix_limit_cents,
		       a.created_at, c.segment
		FROM accounts a JOIN customers c USING (customer_id)
		WHERE a.account_id = $1 AND a.kind = 'customer' FOR UPDATE OF a`, req.SourceAccountID).
		Scan(&t.SourceAccountID, &t.CustomerID, &status, &balance, &reserved, &limit, &r.accountCreatedAt, &t.Segment)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, &BusinessError{http.StatusNotFound, "account_not_found", "conta de origem não encontrada"}
	}
	if err != nil {
		return nil, err
	}
	if status != "active" {
		return nil, &BusinessError{http.StatusUnprocessableEntity, "account_not_active", "conta de origem bloqueada"}
	}

	var keyType, holderType, ispb string
	var keyCreated time.Time
	var flagged bool
	err = tx.QueryRow(ctx, `SELECT key_type, holder_type, ispb, key_created_at, flagged FROM pix_directory WHERE pix_key = $1`,
		req.DestinationPixKey).Scan(&keyType, &holderType, &ispb, &keyCreated, &flagged)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, &BusinessError{http.StatusNotFound, "pix_key_not_found", "chave PIX de destino não encontrada no DICT"}
	}
	if err != nil {
		return nil, err
	}
	r.destination = map[string]any{"pix_key": req.DestinationPixKey, "key_type": keyType, "ispb": ispb,
		"holder_type": holderType, "key_created_at": keyCreated.UTC(), "flagged": flagged}

	if balance-reserved < req.AmountCents {
		return nil, &BusinessError{http.StatusUnprocessableEntity, "insufficient_funds", "saldo disponível insuficiente"}
	}
	day := requestedAt.In(s.Location).Format(time.DateOnly)
	var used int64
	err = tx.QueryRow(ctx, `SELECT used_cents FROM daily_usage WHERE account_id=$1 AND day=$2`, t.SourceAccountID, day).Scan(&used)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	if used+req.AmountCents > limit {
		return nil, &BusinessError{http.StatusUnprocessableEntity, "daily_limit_exceeded", "limite diário de PIX excedido"}
	}

	if _, err := tx.Exec(ctx, `UPDATE accounts SET reserved_cents = reserved_cents + $2 WHERE account_id = $1`,
		t.SourceAccountID, req.AmountCents); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO daily_usage (account_id, day, used_cents) VALUES ($1,$2,$3)
		ON CONFLICT (account_id, day) DO UPDATE SET used_cents = daily_usage.used_cents + EXCLUDED.used_cents`,
		t.SourceAccountID, day, req.AmountCents); err != nil {
		return nil, err
	}

	t.TransferID = newUUID()
	t.Status = StatusPendingEvaluation
	t.AmountCents = req.AmountCents
	t.DestinationPixKey = req.DestinationPixKey
	t.DestinationISPB = ispb
	t.SimulationRunID = req.SimulationRunID
	t.ScenarioID = req.ScenarioID
	t.TraceID = otelx.TraceID(ctx)
	t.RequestedAt = requestedAt.UTC()
	var geo []byte
	if req.Geo != nil {
		geo, _ = json.Marshal(req.Geo)
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO transfers (transfer_id, client_id, source_account_id, customer_id, segment, destination_pix_key,
			destination_ispb, amount_cents, description, device_id, geo, status, simulation_run_id, scenario_id,
			trace_id, traceparent, requested_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)`,
		t.TransferID, clientID, t.SourceAccountID, t.CustomerID, t.Segment, t.DestinationPixKey, ispb,
		t.AmountCents, req.Description, req.DeviceID, geo, t.Status, t.SimulationRunID, t.ScenarioID,
		t.TraceID, kafkax.CurrentTraceparent(ctx), t.RequestedAt); err != nil {
		return nil, err
	}

	// 1.1: o evento leva também o que o antifraude recebe (dados da chave no DICT e idade
	// da conta), para que o mesmo corpo do /fraud/evaluate possa ser refeito offline
	// (rotulagem pela decisão do analista, fase 3) e para o grafo da tela do caso.
	env, err := kafkax.NewEnvelope(ctx, "pix.transfer.requested", "1.1", "core", map[string]any{
		"transfer_id": t.TransferID, "source_account_id": t.SourceAccountID, "customer_id": t.CustomerID,
		"segment": t.Segment, "destination_pix_key": t.DestinationPixKey, "amount_cents": t.AmountCents,
		"device_id": req.DeviceID, "geo": req.Geo, "scenario_id": req.ScenarioID, "requested_at": t.RequestedAt,
		"account_created_at": r.accountCreatedAt.UTC(), "destination": r.destination,
	})
	if err != nil {
		return nil, err
	}
	env.SimulationRunID = t.SimulationRunID
	env.Actor = &kafkax.Actor{Type: "service", ID: clientID}
	if err := outbox.Write(ctx, tx, "pix.transfer.requested", t.TransferID, env); err != nil {
		return nil, err
	}
	return &r, nil
}

// finalize aplica a decisão do antifraude (ou o NOT_EVALUATED) a uma transferência
// ainda em PENDING_EVALUATION. Se outra chamada já decidiu, devolve o estado atual.
func (s *Service) finalize(ctx context.Context, transferID string, d FraudDecision) (*Transfer, error) {
	ctx, span := tracer.Start(ctx, "core.apply_decision", trace.WithAttributes(attribute.String("decision", d.Decision)))
	defer span.End()
	var out *Transfer
	err := pgx.BeginFunc(ctx, s.DB, func(tx pgx.Tx) error {
		t, err := getTransfer(ctx, tx, transferID, true)
		if err != nil {
			return err
		}
		if t.Status != StatusPendingEvaluation {
			out = t
			return nil
		}
		reasons, _ := json.Marshal(d.Reasons)
		rules, _ := json.Marshal(d.RulesHit)
		if _, err := tx.Exec(ctx, `UPDATE transfers SET decision=$2, score=$3, reasons=$4, rules_hit=$5, model_version=$6,
			policy_version=$7, not_evaluated_reason=$8, fraud_latency_ms=$9 WHERE transfer_id=$1`,
			transferID, d.Decision, d.Score, reasons, rules, d.ModelVersion, d.PolicyVersion, d.NotEvaluatedReason,
			d.LatencyMs); err != nil {
			return err
		}
		switch d.Decision {
		case DecisionApproved, DecisionApprovedFlagged, DecisionNotEvaluated:
			err = s.complete(ctx, tx, t, nil)
		case DecisionStepUp:
			_, err = tx.Exec(ctx, `UPDATE transfers SET status=$2, step_up_expires_at=$3 WHERE transfer_id=$1`,
				transferID, StatusPendingStepUp, time.Now().Add(s.StepUpTTL))
		case DecisionBlocked:
			err = s.reject(ctx, tx, t, "blocked_by_fraud", nil)
		default:
			err = fmt.Errorf("decisão desconhecida %q", d.Decision)
		}
		if err != nil {
			return err
		}
		out, err = s.afterDecision(ctx, tx, transferID)
		return err
	})
	return out, err
}

// ResolveStepUp aplica a resposta do step-up: confirm efetiva, deny ou timeout recusam.
func (s *Service) ResolveStepUp(ctx context.Context, transferID, response string) (*Transfer, error) {
	var out *Transfer
	err := pgx.BeginFunc(ctx, s.DB, func(tx pgx.Tx) error {
		t, err := getTransfer(ctx, tx, transferID, true)
		if err != nil {
			return err
		}
		if t.Status != StatusPendingStepUp {
			return &BusinessError{http.StatusConflict, "not_pending_step_up", "transferência não está aguardando step-up (estado " + t.Status + ")"}
		}
		switch response {
		case "confirm":
			err = s.complete(ctx, tx, t, &response)
		case "deny":
			err = s.reject(ctx, tx, t, "step_up_denied", &response)
		case "timeout":
			err = s.reject(ctx, tx, t, "step_up_timeout", &response)
		default:
			err = &BusinessError{http.StatusBadRequest, "invalid_request", "response deve ser confirm ou deny"}
		}
		if err != nil {
			return err
		}
		out, err = s.afterDecision(ctx, tx, transferID)
		return err
	})
	return out, err
}

// complete efetiva: debita o cliente, credita a conta de liquidação e consome a reserva.
func (s *Service) complete(ctx context.Context, tx pgx.Tx, t *Transfer, stepUp *string) error {
	ctx, span := tracer.Start(ctx, "core.ledger.post")
	defer span.End()
	if _, err := tx.Exec(ctx, `UPDATE accounts SET balance_cents = balance_cents - $2, reserved_cents = reserved_cents - $2
		WHERE account_id = $1`, t.SourceAccountID, t.AmountCents); err != nil {
		return err
	}
	// A conta de liquidação não tem saldo em coluna (seria uma linha disputada por todo
	// PIX): o saldo dela é a soma do razão.
	if _, err := tx.Exec(ctx, `INSERT INTO ledger_entries (transfer_id, account_id, direction, amount_cents, kind)
		VALUES ($1,$2,'debit',$4,'pix_out'), ($1,$3,'credit',$4,'pix_out')`,
		t.TransferID, t.SourceAccountID, ClearingAccountID, t.AmountCents); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE transfers SET status=$2, step_up_result=$3, settlement_status='PENDING', decided_at=now()
		WHERE transfer_id=$1`, t.TransferID, StatusCompleted, stepUp)
	return err
}

// reject libera a reserva e devolve o limite diário.
func (s *Service) reject(ctx context.Context, tx pgx.Tx, t *Transfer, reason string, stepUp *string) error {
	if _, err := tx.Exec(ctx, `UPDATE accounts SET reserved_cents = reserved_cents - $2 WHERE account_id = $1`,
		t.SourceAccountID, t.AmountCents); err != nil {
		return err
	}
	day := t.RequestedAt.In(s.Location).Format(time.DateOnly)
	if _, err := tx.Exec(ctx, `UPDATE daily_usage SET used_cents = GREATEST(used_cents - $3, 0) WHERE account_id=$1 AND day=$2`,
		t.SourceAccountID, day, t.AmountCents); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE transfers SET status=$2, rejection_reason=$3, step_up_result=$4, decided_at=now()
		WHERE transfer_id=$1`, t.TransferID, StatusRejected, reason, stepUp)
	return err
}

// afterDecision relê a transferência e, se ela chegou ao estado final, grava
// pix.transfer.decided na outbox, na mesma transação dos lançamentos.
func (s *Service) afterDecision(ctx context.Context, tx pgx.Tx, transferID string) (*Transfer, error) {
	t, err := getTransfer(ctx, tx, transferID, false)
	if err != nil {
		return nil, err
	}
	if t.Status != StatusCompleted && t.Status != StatusRejected {
		return t, nil
	}
	env, err := kafkax.NewEnvelope(ctx, "pix.transfer.decided", "1.0", "core", map[string]any{
		"transfer_id": t.TransferID, "final_status": t.Status, "decision": t.Decision, "score": t.Score,
		"model_version": t.ModelVersion, "policy_version": t.PolicyVersion, "reasons": t.Reasons,
		"rules_hit": t.RulesHit, "segment": t.Segment, "amount_cents": t.AmountCents,
		"source_account_id": t.SourceAccountID, "customer_id": t.CustomerID, "scenario_id": t.ScenarioID,
		"step_up_result": t.StepUpResult, "not_evaluated_reason": t.NotEvaluatedReason,
		"fraud_latency_ms": t.FraudLatencyMs,
	})
	if err != nil {
		return nil, err
	}
	env.TraceID = t.TraceID // sempre o trace da transação, mesmo no step-up e nos workers
	env.SimulationRunID = t.SimulationRunID
	var client string
	if err := tx.QueryRow(ctx, `SELECT client_id FROM transfers WHERE transfer_id=$1`, transferID).Scan(&client); err != nil {
		return nil, err
	}
	env.Actor = &kafkax.Actor{Type: "service", ID: client}
	if err := outbox.Write(ctx, tx, "pix.transfer.decided", t.TransferID, env); err != nil {
		return nil, err
	}
	s.decisions.Add(ctx, 1, metric.WithAttributes(attribute.String("decision", deref(t.Decision)),
		attribute.String("status", t.Status), attribute.String("segment", t.Segment)))
	if t.Status == StatusCompleted {
		select {
		case s.onSettle <- struct{}{}:
		default:
		}
	}
	return t, nil
}

const transferCols = `transfer_id, status, decision, score, reasons, rules_hit, model_version, policy_version,
	not_evaluated_reason, fraud_latency_ms, step_up_result, step_up_expires_at, rejection_reason, amount_cents,
	source_account_id, customer_id, destination_pix_key, destination_ispb, segment, settlement_status, e2e_id,
	simulation_run_id::text, scenario_id, trace_id, requested_at, created_at, decided_at`

// querier é satisfeito por *pgxpool.Pool e por pgx.Tx.
type querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func getTransfer(ctx context.Context, q querier, id string, forUpdate bool) (*Transfer, error) {
	sql := `SELECT ` + transferCols + ` FROM transfers WHERE transfer_id = $1`
	if forUpdate {
		sql += ` FOR UPDATE`
	}
	return scanTransfer(q.QueryRow(ctx, sql, id))
}

func scanTransfer(row pgx.Row) (*Transfer, error) {
	t := &Transfer{}
	err := row.Scan(&t.TransferID, &t.Status, &t.Decision, &t.Score, &t.Reasons, &t.RulesHit, &t.ModelVersion,
		&t.PolicyVersion, &t.NotEvaluatedReason, &t.FraudLatencyMs, &t.StepUpResult, &t.StepUpExpiresAt,
		&t.RejectionReason, &t.AmountCents, &t.SourceAccountID, &t.CustomerID, &t.DestinationPixKey,
		&t.DestinationISPB, &t.Segment, &t.SettlementStatus, &t.E2EID, &t.SimulationRunID, &t.ScenarioID,
		&t.TraceID, &t.RequestedAt, &t.CreatedAt, &t.DecidedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, &BusinessError{http.StatusNotFound, "transfer_not_found", "transferência não encontrada"}
	}
	t.RequestedAt, t.CreatedAt = t.RequestedAt.UTC(), t.CreatedAt.UTC()
	return t, err
}

// contextFromTraceparent devolve um contexto filho do trace original da transferência,
// para que o step-up expirado e a liquidação apareçam no mesmo trace do Jaeger.
func contextFromTraceparent(ctx context.Context, tp string) context.Context {
	if tp == "" {
		return ctx
	}
	return propagation.TraceContext{}.Extract(ctx, propagation.MapCarrier{"traceparent": tp})
}

func newUUID() string { return uuid.NewString() }

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
