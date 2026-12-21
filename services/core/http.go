package main

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/auth"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/httpx"
)

// API registra as rotas do core.
type API struct {
	S          *Service
	LabMode    bool
	LabClients []string // clients que podem usar /lab/* e simulated_at
}

var (
	uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	keyRe  = regexp.MustCompile(`^[A-Za-z0-9._:\-]{8,128}$`)
)

func (a *API) Register(mux *http.ServeMux, v *auth.Verifier) {
	protect := v.Middleware()
	mux.Handle("POST /pix/transfers", protect(http.HandlerFunc(a.createTransfer)))
	mux.Handle("GET /pix/transfers/{transfer_id}", protect(http.HandlerFunc(a.getTransfer)))
	mux.Handle("POST /pix/transfers/{transfer_id}/step-up", protect(http.HandlerFunc(a.stepUp)))
	mux.Handle("GET /accounts/{account_id}", protect(http.HandlerFunc(a.getAccount)))
	mux.Handle("POST /lab/population", protect(a.labOnly(http.HandlerFunc(a.createPopulation))))
	mux.Handle("GET /lab/runs/{run_id}/summary", protect(a.labOnly(http.HandlerFunc(a.runSummary))))
}

func (a *API) isLabClient(r *http.Request) bool {
	c, ok := auth.FromContext(r.Context())
	return ok && a.LabMode && slices.Contains(a.LabClients, c.AuthorizedParty)
}

func (a *API) labOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !a.isLabClient(r) {
			httpx.Error(w, http.StatusForbidden, "forbidden", "rota de laboratório: só com LAB_MODE e para o client do simulador")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeErr(w http.ResponseWriter, err error) {
	var be *BusinessError
	if errors.As(err, &be) {
		httpx.Error(w, be.Status, be.Code, be.Message)
		return
	}
	httpx.Error(w, http.StatusInternalServerError, "internal", err.Error())
}

func (a *API) createTransfer(w http.ResponseWriter, r *http.Request) {
	key := r.Header.Get("Idempotency-Key")
	if !keyRe.MatchString(key) {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "header Idempotency-Key obrigatório (8 a 128 caracteres)")
		return
	}
	var req CreateTransferRequest
	if !httpx.DecodeJSON(w, r, &req, 16<<10) {
		return
	}
	switch {
	case !uuidRe.MatchString(req.SourceAccountID):
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "source_account_id deve ser um UUID")
		return
	case req.DestinationPixKey == "" || len(req.DestinationPixKey) > 77:
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "destination_pix_key inválida")
		return
	case req.AmountCents < 1 || req.AmountCents > 100_000_000:
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "amount_cents fora do intervalo")
		return
	case req.Description != nil && len([]rune(*req.Description)) > 140:
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "description acima de 140 caracteres")
		return
	case req.SimulationRunID != nil && !uuidRe.MatchString(*req.SimulationRunID):
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "simulation_run_id deve ser um UUID")
		return
	}
	requestedAt := time.Now()
	if req.SimulatedAt != nil {
		if !a.isLabClient(r) {
			httpx.Error(w, http.StatusForbidden, "forbidden", "simulated_at só é aceito do simulador em homologação")
			return
		}
		requestedAt = *req.SimulatedAt
	}
	span := trace.SpanFromContext(r.Context())
	if req.SimulationRunID != nil {
		span.SetAttributes(attribute.String("simulation_run_id", *req.SimulationRunID))
	}
	if req.ScenarioID != nil {
		span.SetAttributes(attribute.String("scenario_id", *req.ScenarioID))
	}
	c, _ := auth.FromContext(r.Context())
	res, err := a.S.Create(r.Context(), c.AuthorizedParty, key, req, requestedAt)
	if err != nil {
		writeErr(w, err)
		return
	}
	if res.Replayed {
		w.Header().Set("Idempotent-Replayed", "true")
	}
	if res.Transfer == nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(res.Status)
		_, _ = w.Write(res.Body)
		return
	}
	httpx.JSON(w, res.Status, res.Transfer)
}

func (a *API) getTransfer(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("transfer_id")
	if !uuidRe.MatchString(id) {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "transfer_id deve ser um UUID")
		return
	}
	t, err := getTransfer(r.Context(), a.S.DB, id, false)
	if err != nil {
		writeErr(w, err)
		return
	}
	rows, err := a.S.DB.Query(r.Context(), `SELECT entry_id, account_id::text, direction, amount_cents, kind, created_at
		FROM ledger_entries WHERE transfer_id=$1 ORDER BY entry_id`, id)
	if err != nil {
		writeErr(w, err)
		return
	}
	entries, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (LedgerEntry, error) {
		var e LedgerEntry
		err := row.Scan(&e.EntryID, &e.AccountID, &e.Direction, &e.AmountCents, &e.Kind, &e.CreatedAt)
		e.CreatedAt = e.CreatedAt.UTC()
		return e, err
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	t.Entries = entries
	if t.Entries == nil {
		t.Entries = []LedgerEntry{}
	}
	httpx.JSON(w, http.StatusOK, t)
}

func (a *API) stepUp(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("transfer_id")
	var body struct {
		Response string `json:"response"`
	}
	if !uuidRe.MatchString(id) {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "transfer_id deve ser um UUID")
		return
	}
	if !httpx.DecodeJSON(w, r, &body, 1<<10) {
		return
	}
	if body.Response != "confirm" && body.Response != "deny" {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "response deve ser confirm ou deny")
		return
	}
	trace.SpanFromContext(r.Context()).SetAttributes(attribute.String("transfer_id", id))
	t, err := a.S.ResolveStepUp(r.Context(), id, body.Response)
	if err != nil {
		writeErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, t)
}

func (a *API) getAccount(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("account_id")
	if !uuidRe.MatchString(id) {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "account_id deve ser um UUID")
		return
	}
	var acc Account
	day := time.Now().In(a.S.Location).Format(time.DateOnly)
	err := a.S.DB.QueryRow(r.Context(), `
		SELECT a.account_id, a.customer_id, c.segment, a.status, a.balance_cents, a.reserved_cents,
		       a.daily_pix_limit_cents, coalesce(u.used_cents, 0), a.created_at
		FROM accounts a JOIN customers c USING (customer_id)
		LEFT JOIN daily_usage u ON u.account_id = a.account_id AND u.day = $2
		WHERE a.account_id = $1 AND a.kind = 'customer'`, id, day).
		Scan(&acc.AccountID, &acc.CustomerID, &acc.Segment, &acc.Status, &acc.BalanceCents, &acc.ReservedCents,
			&acc.DailyPixLimitCents, &acc.DailyPixUsedCents, &acc.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		httpx.Error(w, http.StatusNotFound, "account_not_found", "conta não encontrada")
		return
	}
	if err != nil {
		writeErr(w, err)
		return
	}
	acc.AvailableCents = acc.BalanceCents - acc.ReservedCents
	acc.CreatedAt = acc.CreatedAt.UTC()
	httpx.JSON(w, http.StatusOK, acc)
}

// Population é o corpo do POST /lab/population (dados sempre sintéticos).
type Population struct {
	Customers []struct {
		CustomerID         string     `json:"customer_id"`
		AccountID          string     `json:"account_id"`
		Segment            string     `json:"segment"`
		DisplayName        string     `json:"display_name"`
		BalanceCents       int64      `json:"balance_cents"`
		DailyPixLimitCents int64      `json:"daily_pix_limit_cents"`
		PixKey             string     `json:"pix_key"`
		CreatedAt          *time.Time `json:"created_at"`
	} `json:"customers"`
	Directory []struct {
		PixKey       string     `json:"pix_key"`
		KeyType      string     `json:"key_type"`
		HolderName   string     `json:"holder_name"`
		HolderType   string     `json:"holder_type"`
		ISPB         string     `json:"ispb"`
		KeyCreatedAt *time.Time `json:"key_created_at"`
		Flagged      bool       `json:"flagged"`
	} `json:"directory"`
}

func (a *API) createPopulation(w http.ResponseWriter, r *http.Request) {
	var p Population
	if !httpx.DecodeJSON(w, r, &p, 16<<20) {
		return
	}
	if len(p.Customers) > 5000 || len(p.Directory) > 20000 {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "lote grande demais")
		return
	}
	now := time.Now()
	var nc, na, nd int64
	err := pgx.BeginFunc(r.Context(), a.S.DB, func(tx pgx.Tx) error {
		b := &pgx.Batch{}
		for _, c := range p.Customers {
			created := now
			if c.CreatedAt != nil {
				created = *c.CreatedAt
			}
			b.Queue(`INSERT INTO customers (customer_id, display_name, segment, created_at) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`,
				c.CustomerID, c.DisplayName, c.Segment, created)
			b.Queue(`INSERT INTO accounts (account_id, customer_id, balance_cents, daily_pix_limit_cents, created_at)
				VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING`, c.AccountID, c.CustomerID, c.BalanceCents, c.DailyPixLimitCents, created)
			b.Queue(`INSERT INTO pix_keys (pix_key, account_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, c.PixKey, c.AccountID)
		}
		for _, d := range p.Directory {
			created := now
			if d.KeyCreatedAt != nil {
				created = *d.KeyCreatedAt
			}
			ht := d.HolderType
			if ht == "" {
				ht = "pf"
			}
			b.Queue(`INSERT INTO pix_directory (pix_key, key_type, holder_name, holder_type, ispb, key_created_at, flagged)
				VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING`, d.PixKey, d.KeyType, d.HolderName, ht, d.ISPB, created, d.Flagged)
		}
		br := tx.SendBatch(r.Context(), b)
		for range p.Customers {
			for _, n := range []*int64{&nc, &na, nil} {
				tag, err := br.Exec()
				if err != nil {
					br.Close()
					return err
				}
				if n != nil {
					*n += tag.RowsAffected()
				}
			}
		}
		for range p.Directory {
			tag, err := br.Exec()
			if err != nil {
				br.Close()
				return err
			}
			nd += tag.RowsAffected()
		}
		return br.Close()
	})
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_population", err.Error())
		return
	}
	httpx.JSON(w, http.StatusCreated, map[string]int64{"customers": nc, "accounts": na, "directory_keys": nd})
}

func (a *API) runSummary(w http.ResponseWriter, r *http.Request) {
	run := r.PathValue("run_id")
	if !uuidRe.MatchString(run) {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "run_id deve ser um UUID")
		return
	}
	out, err := a.summary(r.Context(), run)
	if err != nil {
		writeErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, out)
}

func (a *API) summary(ctx context.Context, run string) (map[string]any, error) {
	byStatus, byDecision := map[string]int64{}, map[string]int64{}
	var total int64
	rows, err := a.S.DB.Query(ctx, `SELECT status, coalesce(decision,'-'), count(*) FROM transfers
		WHERE simulation_run_id = $1 GROUP BY 1, 2`, run)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var st, dec string
		var n int64
		if err := rows.Scan(&st, &dec, &n); err != nil {
			rows.Close()
			return nil, err
		}
		byStatus[st] += n
		if dec != "-" {
			byDecision[dec] += n
		}
		total += n
	}
	rows.Close()
	var events, published, requested int64
	if err := a.S.DB.QueryRow(ctx, `SELECT count(*) FILTER (WHERE topic='pix.transfer.decided'),
		count(*) FILTER (WHERE topic='pix.transfer.decided' AND published_at IS NOT NULL),
		count(*) FILTER (WHERE topic='pix.transfer.requested')
		FROM outbox WHERE payload->>'simulation_run_id' = $1`, run).Scan(&events, &published, &requested); err != nil {
		return nil, err
	}
	// Liquidação no SPI é assíncrona (worker em lotes): o smoke espera esta fila esvaziar
	// antes de medir latência, senão mede a disputa de CPU com o backlog.
	var settlementPending int64
	if err := a.S.DB.QueryRow(ctx, `SELECT count(*) FROM transfers WHERE simulation_run_id = $1
		AND settlement_status = 'PENDING'`, run).Scan(&settlementPending); err != nil {
		return nil, err
	}
	var debits, credits int64
	if err := a.S.DB.QueryRow(ctx, `SELECT coalesce(sum(e.amount_cents) FILTER (WHERE e.direction='debit'),0),
		coalesce(sum(e.amount_cents) FILTER (WHERE e.direction='credit'),0)
		FROM ledger_entries e JOIN transfers t USING (transfer_id) WHERE t.simulation_run_id = $1`, run).Scan(&debits, &credits); err != nil {
		return nil, err
	}
	return map[string]any{
		"simulation_run_id": run, "transfers": total, "by_status": byStatus, "by_decision": byDecision,
		"requested_events": requested, "decided_events": events, "decided_events_published": published,
		"pending_step_up": byStatus[StatusPendingStepUp], "ledger_balanced": debits == credits,
		"debits_cents": debits, "credits_cents": credits, "settlement_pending": settlementPending,
	}, nil
}
