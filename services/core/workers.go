package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

// SPIClient chama o SPI simulado.
type SPIClient struct {
	URL  string
	HTTP *http.Client
}

type settlement struct {
	E2EID  string `json:"e2e_id"`
	Status string `json:"status"`
	Reason string `json:"reason"`
}

func (c *SPIClient) Settle(ctx context.Context, transferID string, amount int64, pixKey, ispb string) (*settlement, error) {
	body, _ := json.Marshal(map[string]any{"transfer_id": transferID, "amount_cents": amount,
		"payer_ispb": SecureBankISPB, "payee_ispb": ispb, "payee_pix_key": pixKey})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, c.URL+"/spi/settlements", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("spi: status %d", resp.StatusCode)
	}
	var s settlement
	return &s, json.NewDecoder(resp.Body).Decode(&s)
}

// Workers roda as tarefas de fundo do core: liquidação no SPI, expiração do step-up e
// recuperação de transferências que ficaram sem decisão (queda no meio da avaliação).
type Workers struct {
	S          *Service
	SPI        *SPIClient
	Interval   time.Duration
	StuckAfter time.Duration
}

func (w *Workers) Run(ctx context.Context) error {
	t := time.NewTicker(w.Interval)
	defer t.Stop()
	for {
		w.settlePending(ctx)
		w.expireStepUps(ctx)
		w.recoverStuck(ctx)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		case <-w.S.onSettle:
		}
	}
}

type pendingRow struct {
	id, pixKey, ispb, traceparent string
	amount                        int64
}

func (w *Workers) ids(ctx context.Context, sql string, args ...any) []pendingRow {
	rows, err := w.S.DB.Query(ctx, sql, args...)
	if err != nil {
		slog.Error("workers: consulta", "erro", err)
		return nil
	}
	defer rows.Close()
	var out []pendingRow
	for rows.Next() {
		var r pendingRow
		if err := rows.Scan(&r.id, &r.amount, &r.pixKey, &r.ispb, &r.traceparent); err == nil {
			out = append(out, r)
		}
	}
	return out
}

func (w *Workers) settlePending(ctx context.Context) {
	for _, r := range w.ids(ctx, `SELECT transfer_id, amount_cents, destination_pix_key, destination_ispb, coalesce(traceparent,'')
		FROM transfers WHERE settlement_status = 'PENDING' AND settlement_attempts < 20
		ORDER BY decided_at LIMIT 200`) {
		sctx, span := tracer.Start(contextFromTraceparent(ctx, r.traceparent), "core.spi.settle",
			trace.WithAttributes(attribute.String("transfer_id", r.id)))
		res, err := w.SPI.Settle(sctx, r.id, r.amount, r.pixKey, r.ispb)
		if err != nil {
			span.RecordError(err)
			span.End()
			_, _ = w.S.DB.Exec(ctx, `UPDATE transfers SET settlement_attempts = settlement_attempts + 1 WHERE transfer_id=$1`, r.id)
			slog.Warn("liquidação falhou, nova tentativa depois", "transfer_id", r.id, "erro", err)
			return // SPI fora: tenta tudo de novo no próximo ciclo
		}
		err = pgx.BeginFunc(sctx, w.S.DB, func(tx pgx.Tx) error {
			t, err := getTransfer(sctx, tx, r.id, true)
			if err != nil || t.SettlementStatus == nil || *t.SettlementStatus != "PENDING" {
				return err
			}
			if res.Status == "RETURNED" {
				// Devolução: lançamentos de estorno, o razão continua só de inclusão.
				if _, err := tx.Exec(sctx, `UPDATE accounts SET balance_cents = balance_cents + $2 WHERE account_id=$1`,
					t.SourceAccountID, t.AmountCents); err != nil {
					return err
				}
				if _, err := tx.Exec(sctx, `INSERT INTO ledger_entries (transfer_id, account_id, direction, amount_cents, kind)
					VALUES ($1,$3,'debit',$4,'pix_out_return'), ($1,$2,'credit',$4,'pix_out_return')`,
					t.TransferID, t.SourceAccountID, ClearingAccountID, t.AmountCents); err != nil {
					return err
				}
			}
			_, err = tx.Exec(sctx, `UPDATE transfers SET settlement_status=$2, e2e_id=$3, settlement_attempts=settlement_attempts+1
				WHERE transfer_id=$1`, r.id, res.Status, res.E2EID)
			return err
		})
		if err != nil {
			span.RecordError(err)
			slog.Error("liquidação: gravar resultado", "transfer_id", r.id, "erro", err)
		}
		span.End()
	}
}

func (w *Workers) expireStepUps(ctx context.Context) {
	for _, r := range w.ids(ctx, `SELECT transfer_id, amount_cents, destination_pix_key, destination_ispb, coalesce(traceparent,'')
		FROM transfers WHERE status = 'PENDING_STEP_UP' AND step_up_expires_at < now() LIMIT 200`) {
		sctx, span := tracer.Start(contextFromTraceparent(ctx, r.traceparent), "core.step_up.expire",
			trace.WithAttributes(attribute.String("transfer_id", r.id)))
		if _, err := w.S.ResolveStepUp(sctx, r.id, "timeout"); err != nil {
			slog.Warn("step-up: expirar", "transfer_id", r.id, "erro", err)
		}
		span.End()
	}
}

func (w *Workers) recoverStuck(ctx context.Context) {
	for _, r := range w.ids(ctx, `SELECT transfer_id, amount_cents, destination_pix_key, destination_ispb, coalesce(traceparent,'')
		FROM transfers WHERE status = 'PENDING_EVALUATION' AND created_at < now() - $1::interval LIMIT 200`,
		fmt.Sprintf("%d milliseconds", w.StuckAfter.Milliseconds())) {
		sctx, span := tracer.Start(contextFromTraceparent(ctx, r.traceparent), "core.recover_not_evaluated",
			trace.WithAttributes(attribute.String("transfer_id", r.id)))
		reason := "error"
		if _, err := w.S.finalize(sctx, r.id, FraudDecision{Decision: DecisionNotEvaluated, NotEvaluatedReason: &reason,
			Reasons: []Reason{}, RulesHit: []string{}}); err != nil {
			slog.Warn("recuperação: NOT_EVALUATED", "transfer_id", r.id, "erro", err)
		} else {
			slog.Warn("transferência sem decisão recuperada como NOT_EVALUATED", "transfer_id", r.id)
		}
		span.End()
	}
}
