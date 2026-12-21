package main

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// LogLine é uma linha do log ao vivo (contracts/openapi/simulador.openapi.yaml).
type LogLine struct {
	Seq            int64           `json:"seq"`
	RunID          string          `json:"run_id"`
	TransferID     *string         `json:"transfer_id"`
	IdempotencyKey string          `json:"-"`
	ScenarioID     string          `json:"scenario_id"`
	InstanceID     *string         `json:"instance_id"`
	Label          string          `json:"label"`
	Segment        string          `json:"segment"`
	AccountID      string          `json:"account_id"`
	AmountCents    int64           `json:"amount_cents"`
	HTTPStatus     int             `json:"http_status"`
	CoreStatus     *string         `json:"core_status"`
	Decision       *string         `json:"decision"`
	Score          *float64        `json:"score"`
	Reasons        json.RawMessage `json:"reasons"`
	RulesHit       json.RawMessage `json:"rules_hit"`
	ModelVersion   *string         `json:"model_version"`
	LatencyMs      float64         `json:"latency_ms"`
	FraudLatencyMs *float64        `json:"fraud_latency_ms"`
	StepUpMode     string          `json:"step_up_mode"`
	StepUpResult   *string         `json:"step_up_result"`
	CaseExpected   bool            `json:"case_expected"`
	Error          *string         `json:"error"`
	TraceID        string          `json:"trace_id"`
	JaegerURL      string          `json:"jaeger_url"`
	SentAt         time.Time       `json:"sent_at"`
	SimulatedAt    time.Time       `json:"simulated_at"`
	FinalAt        *time.Time      `json:"final_at"`
}

// RunRow é uma execução gravada.
type RunRow struct {
	RunID         string          `json:"run_id"`
	Status        string          `json:"status"`
	Request       json.RawMessage `json:"request"`
	CreatedBy     string          `json:"created_by"`
	CreatedByName *string         `json:"created_by_name"`
	StartedAt     time.Time       `json:"started_at"`
	FinishedAt    *time.Time      `json:"finished_at"`
	Sent          int             `json:"sent"`
	Answered      int             `json:"answered"`
	Errors        int             `json:"errors"`
	Error         *string         `json:"error"`
}

// Store acessa o banco do simulador.
type Store struct{ DB *pgxpool.Pool }

func (s *Store) InsertLine(ctx context.Context, l *LogLine) error {
	final := l.CoreStatus != nil && (*l.CoreStatus == "COMPLETED" || *l.CoreStatus == "REJECTED")
	var finalAt *time.Time
	if final || l.Error != nil {
		now := time.Now().UTC()
		finalAt = &now
	}
	l.FinalAt = finalAt
	return s.DB.QueryRow(ctx, `INSERT INTO run_transfers (run_id, transfer_id, idempotency_key, scenario_id, instance_id,
		label, segment, account_id, amount_cents, http_status, core_status, decision, score, reasons, rules_hit,
		model_version, latency_ms, fraud_latency_ms, step_up_mode, step_up_result, error, trace_id, sent_at,
		simulated_at, final_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25)
		ON CONFLICT (transfer_id) DO UPDATE SET http_status = EXCLUDED.http_status
		RETURNING seq`,
		l.RunID, l.TransferID, l.IdempotencyKey, l.ScenarioID, l.InstanceID, l.Label, l.Segment, l.AccountID,
		l.AmountCents, l.HTTPStatus, l.CoreStatus, l.Decision, l.Score, l.Reasons, l.RulesHit, l.ModelVersion,
		l.LatencyMs, l.FraudLatencyMs, l.StepUpMode, l.StepUpResult, l.Error, l.TraceID, l.SentAt, l.SimulatedAt,
		finalAt).Scan(&l.Seq)
}

// UpdateFinal grava o estado final depois do step-up.
func (s *Store) UpdateFinal(ctx context.Context, l *LogLine) error {
	now := time.Now().UTC()
	l.FinalAt = &now
	_, err := s.DB.Exec(ctx, `UPDATE run_transfers SET core_status=$2, step_up_result=$3, final_at=$4 WHERE transfer_id=$1`,
		l.TransferID, l.CoreStatus, l.StepUpResult, now)
	return err
}

// UpdateFromEvent aplica o pix.transfer.decided consumido do Kafka. Devolve a linha
// atualizada (ou nil se a transferência não é de uma execução nossa).
func (s *Store) UpdateFromEvent(ctx context.Context, transferID, finalStatus string, stepUp *string) (*LogLine, error) {
	tag, err := s.DB.Exec(ctx, `UPDATE run_transfers SET core_status=$2, step_up_result=coalesce($3, step_up_result),
		final_at=coalesce(final_at, now()) WHERE transfer_id=$1 AND (core_status IS DISTINCT FROM $2 OR final_at IS NULL)`,
		transferID, finalStatus, stepUp)
	if err != nil || tag.RowsAffected() == 0 {
		return nil, err
	}
	rows, err := s.DB.Query(ctx, `SELECT `+lineCols+` FROM run_transfers WHERE transfer_id=$1`, transferID)
	if err != nil {
		return nil, err
	}
	lines, err := collectLines(rows)
	if err != nil || len(lines) == 0 {
		return nil, err
	}
	return lines[0], nil
}

const lineCols = `seq, run_id::text, transfer_id::text, scenario_id, instance_id, label, segment, account_id::text,
	amount_cents, http_status, core_status, decision, score, reasons, rules_hit, model_version, latency_ms,
	fraud_latency_ms, step_up_mode, step_up_result, error, trace_id, sent_at, simulated_at, final_at`

func collectLines(rows pgx.Rows) ([]*LogLine, error) {
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (*LogLine, error) {
		l := &LogLine{}
		err := r.Scan(&l.Seq, &l.RunID, &l.TransferID, &l.ScenarioID, &l.InstanceID, &l.Label, &l.Segment, &l.AccountID,
			&l.AmountCents, &l.HTTPStatus, &l.CoreStatus, &l.Decision, &l.Score, &l.Reasons, &l.RulesHit, &l.ModelVersion,
			&l.LatencyMs, &l.FraudLatencyMs, &l.StepUpMode, &l.StepUpResult, &l.Error, &l.TraceID, &l.SentAt,
			&l.SimulatedAt, &l.FinalAt)
		d := deref(l.Decision)
		l.CaseExpected = d == "APPROVED_FLAGGED" || d == "STEP_UP" || d == "BLOCKED"
		l.SentAt, l.SimulatedAt = l.SentAt.UTC(), l.SimulatedAt.UTC()
		return l, err
	})
}

func (s *Store) Lines(ctx context.Context, runID string, beforeSeq int64, limit int) ([]*LogLine, error) {
	if beforeSeq <= 0 {
		beforeSeq = 1<<62 - 1
	}
	rows, err := s.DB.Query(ctx, `SELECT `+lineCols+` FROM run_transfers WHERE run_id=$1 AND seq < $2
		ORDER BY seq DESC LIMIT $3`, runID, beforeSeq, limit)
	if err != nil {
		return nil, err
	}
	return collectLines(rows)
}

func (s *Store) Line(ctx context.Context, runID, transferID string) (*LogLine, error) {
	rows, err := s.DB.Query(ctx, `SELECT `+lineCols+` FROM run_transfers WHERE run_id=$1 AND transfer_id=$2`, runID, transferID)
	if err != nil {
		return nil, err
	}
	lines, err := collectLines(rows)
	if err != nil {
		return nil, err
	}
	if len(lines) == 0 {
		return nil, pgx.ErrNoRows
	}
	return lines[0], nil
}

func (s *Store) CreateRun(ctx context.Context, id string, req RunRequest, by, byName string) error {
	raw, _ := json.Marshal(req)
	_, err := s.DB.Exec(ctx, `INSERT INTO runs (run_id, status, request, created_by, created_by_name) VALUES ($1,'running',$2,$3,$4)`,
		id, raw, by, byName)
	return err
}

func (s *Store) SetRunStatus(ctx context.Context, id, status string, sent, answered, errs int64, errMsg *string) error {
	finished := status != "running" && status != "paused"
	_, err := s.DB.Exec(ctx, `UPDATE runs SET status=$2, sent=$3, answered=$4, errors=$5, error=coalesce($6, error),
		finished_at = CASE WHEN $7 THEN coalesce(finished_at, now()) ELSE finished_at END WHERE run_id=$1`,
		id, status, sent, answered, errs, errMsg, finished)
	return err
}

const runCols = `run_id::text, status, request, created_by, created_by_name, started_at, finished_at, sent, answered, errors, error`

func scanRun(r pgx.Row) (*RunRow, error) {
	x := &RunRow{}
	err := r.Scan(&x.RunID, &x.Status, &x.Request, &x.CreatedBy, &x.CreatedByName, &x.StartedAt, &x.FinishedAt,
		&x.Sent, &x.Answered, &x.Errors, &x.Error)
	return x, err
}

func (s *Store) Run(ctx context.Context, id string) (*RunRow, error) {
	return scanRun(s.DB.QueryRow(ctx, `SELECT `+runCols+` FROM runs WHERE run_id=$1`, id))
}

func (s *Store) Runs(ctx context.Context, limit int) ([]*RunRow, error) {
	rows, err := s.DB.Query(ctx, `SELECT `+runCols+` FROM runs ORDER BY started_at DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (*RunRow, error) { return scanRun(r) })
}

// LastSimulatedAt é o instante simulado mais recente já enviado (zero se não houver).
func (s *Store) LastSimulatedAt(ctx context.Context) (time.Time, error) {
	var t *time.Time
	err := s.DB.QueryRow(ctx, `SELECT max(simulated_at) FROM run_transfers`).Scan(&t)
	if err != nil || t == nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}

// FailOrphans marca como failed as execuções que ficaram "running" de um processo anterior.
func (s *Store) FailOrphans(ctx context.Context) (int64, error) {
	tag, err := s.DB.Exec(ctx, `UPDATE runs SET status='failed', error='o simulador reiniciou durante a execução',
		finished_at=now() WHERE status IN ('running','paused')`)
	return tag.RowsAffected(), err
}

// Discard apaga o log da execução no simulador. O razão do core e a auditoria são só de
// inclusão e continuam com tudo.
func (s *Store) Discard(ctx context.Context, id string) (int64, error) {
	var n int64
	err := pgx.BeginFunc(ctx, s.DB, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM run_transfers WHERE run_id=$1`, id)
		if err != nil {
			return err
		}
		n = tag.RowsAffected()
		_, err = tx.Exec(ctx, `UPDATE runs SET status='discarded' WHERE run_id=$1`, id)
		return err
	})
	return n, err
}

// Latency em milissegundos.
type Latency struct {
	P50 *float64 `json:"p50_ms"`
	P99 *float64 `json:"p99_ms"`
	Max *float64 `json:"max_ms"`
}

// ScenarioScore é a linha do placar por cenário.
type ScenarioScore struct {
	ScenarioID     string           `json:"scenario_id"`
	Label          string           `json:"label"`
	Count          int64            `json:"count"`
	Detected       int64            `json:"detected"`
	FalsePositives int64            `json:"false_positives"`
	NotEvaluated   int64            `json:"not_evaluated"`
	ByDecision     map[string]int64 `json:"by_decision"`
	Latency        Latency          `json:"latency"`
}

// Scoreboard compara o esperado (rótulo do cenário) com o decidido.
func (s *Store) Scoreboard(ctx context.Context, runID string) (map[string]any, error) {
	type cell struct {
		Label    string `json:"label"`
		Decision string `json:"decision"`
		Count    int64  `json:"count"`
	}
	rows, err := s.DB.Query(ctx, `
		SELECT scenario_id, label,
		       CASE WHEN decision IS NOT NULL THEN decision
		            WHEN http_status BETWEEN 400 AND 499 THEN 'REJEITADA_NO_CORE' ELSE 'ERRO' END AS d,
		       count(*)
		FROM run_transfers WHERE run_id = $1 GROUP BY 1, 2, 3 ORDER BY 1, 3`, runID)
	if err != nil {
		return nil, err
	}
	byScenario := map[string]*ScenarioScore{}
	var order []string
	matrix := map[[2]string]int64{}
	totals := map[string]int64{}
	flag := func(d string) bool { return d == "APPROVED_FLAGGED" || d == "STEP_UP" || d == "BLOCKED" }
	var fraudEval, fraudDet, legitEval, legitFP int64
	for rows.Next() {
		var sc, label, d string
		var n int64
		if err := rows.Scan(&sc, &label, &d, &n); err != nil {
			rows.Close()
			return nil, err
		}
		x := byScenario[sc]
		if x == nil {
			x = &ScenarioScore{ScenarioID: sc, Label: label, ByDecision: map[string]int64{}}
			byScenario[sc] = x
			order = append(order, sc)
		}
		x.Count += n
		x.ByDecision[d] += n
		matrix[[2]string{label, d}] += n
		totals["sent"] += n
		totals[d] += n
		evaluated := d != "NOT_EVALUATED" && d != "REJEITADA_NO_CORE" && d != "ERRO"
		if d == "NOT_EVALUATED" {
			x.NotEvaluated += n
		}
		if label == "fraud" && evaluated {
			fraudEval += n
			if flag(d) {
				x.Detected += n
				fraudDet += n
			}
		}
		if label == "legit" && evaluated {
			legitEval += n
			if flag(d) {
				x.FalsePositives += n
				legitFP += n
			}
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	lat := func(where string, args ...any) (Latency, error) {
		var l Latency
		err := s.DB.QueryRow(ctx, `SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY latency_ms),
			percentile_cont(0.99) WITHIN GROUP (ORDER BY latency_ms), max(latency_ms)
			FROM run_transfers WHERE run_id = $1 AND http_status BETWEEN 200 AND 299 `+where, args...).Scan(&l.P50, &l.P99, &l.Max)
		return l, err
	}
	overall, err := lat("", runID)
	if err != nil {
		return nil, err
	}
	var fraudLat Latency
	if err := s.DB.QueryRow(ctx, `SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY fraud_latency_ms),
		percentile_cont(0.99) WITHIN GROUP (ORDER BY fraud_latency_ms), max(fraud_latency_ms)
		FROM run_transfers WHERE run_id = $1 AND fraud_latency_ms IS NOT NULL`, runID).Scan(&fraudLat.P50, &fraudLat.P99, &fraudLat.Max); err != nil {
		return nil, err
	}
	scen := make([]*ScenarioScore, 0, len(order))
	for _, id := range order {
		x := byScenario[id]
		if x.Latency, err = lat("AND scenario_id = $2", runID, id); err != nil {
			return nil, err
		}
		scen = append(scen, x)
	}
	cells := []cell{}
	for k, n := range matrix {
		cells = append(cells, cell{Label: k[0], Decision: k[1], Count: n})
	}
	ratio := func(a, b int64) *float64 {
		if b == 0 {
			return nil
		}
		v := float64(a) / float64(b)
		return &v
	}
	var pendingStepUp int64
	if err := s.DB.QueryRow(ctx, `SELECT count(*) FROM run_transfers WHERE run_id=$1 AND core_status='PENDING_STEP_UP'`,
		runID).Scan(&pendingStepUp); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	totals["pending_step_up"] = pendingStepUp
	return map[string]any{
		"run_id": runID, "totals": totals, "matrix": cells,
		"detection_rate": ratio(fraudDet, fraudEval), "false_positive_rate": ratio(legitFP, legitEval),
		"latency": overall, "fraud_latency": fraudLat, "scenarios": scen,
	}, nil
}
