package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/config"
)

var (
	coreURL      = config.String("CORE_URL", "http://core:8080")
	simulatorURL = config.String("SIMULATOR_URL", "http://simulador:8080")
)

// Conta própria do smoke, criada pelo /lab/population do core (idempotente). Saldo e
// limite altos para o teste poder rodar muitas vezes com transferências de R$ 1,00.
const (
	smokeCustomer = "5e0e0000-0000-4000-8000-000000000001"
	smokeAccount  = "5e0e0000-0000-4000-8000-000000000002"
	smokeDest     = "5e0e0000-0000-4000-8000-0000000000de" // chave aleatória (evp) no DICT simulado
)

func uuid4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func send(ctx context.Context, method, u, token string, body any, hdr map[string]string) (int, []byte, http.Header) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequestWithContext(ctx, method, u, rd)
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return 0, []byte(err.Error()), nil
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b, resp.Header
}

func ensureSmokeAccount(ctx context.Context, token string) bool {
	old := time.Now().AddDate(-2, 0, 0).UTC()
	pop := map[string]any{
		"customers": []map[string]any{{
			"customer_id": smokeCustomer, "account_id": smokeAccount, "segment": "varejo",
			"display_name": "Cliente do teste de fumaça", "balance_cents": int64(1e12),
			"daily_pix_limit_cents": int64(1e12), "pix_key": "5e0e0000-0000-4000-8000-0000000000aa", "created_at": old,
		}},
		"directory": []map[string]any{{
			"pix_key": smokeDest, "key_type": "evp", "holder_name": "Recebedor do teste de fumaça",
			"holder_type": "pf", "ispb": "12345678", "key_created_at": old,
		}},
	}
	st, body, _ := send(ctx, http.MethodPost, coreURL+"/lab/population", token, pop, nil)
	step(st == http.StatusOK || st == http.StatusCreated, "conta do teste criada no core por /lab/population (%d %.120s)", st, body)
	return st < 300
}

type transfer struct {
	TransferID         string  `json:"transfer_id"`
	Status             string  `json:"status"`
	Decision           *string `json:"decision"`
	NotEvaluatedReason *string `json:"not_evaluated_reason"`
	Entries            []any   `json:"entries"`
}

func pix(ctx context.Context, token, key, runID string, cents int64) (int, transfer, http.Header, []byte) {
	body := map[string]any{"source_account_id": smokeAccount, "destination_pix_key": smokeDest,
		"amount_cents": cents, "simulation_run_id": runID, "scenario_id": "smoke"}
	st, raw, h := send(ctx, http.MethodPost, coreURL+"/pix/transfers", token, body, map[string]string{"Idempotency-Key": key})
	var t transfer
	_ = json.Unmarshal(raw, &t)
	return st, t, h, raw
}

func getTransfer(ctx context.Context, token, id string) transfer {
	_, raw, _ := send(ctx, http.MethodGet, coreURL+"/pix/transfers/"+id, token, nil, nil)
	var t transfer
	_ = json.Unmarshal(raw, &t)
	return t
}

type summary struct {
	Transfers        int64            `json:"transfers"`
	ByStatus         map[string]int64 `json:"by_status"`
	ByDecision       map[string]int64 `json:"by_decision"`
	DecidedEvents    int64            `json:"decided_events"`
	DecidedPublished int64            `json:"decided_events_published"`
	PendingStepUp    int64            `json:"pending_step_up"`
	SettlementPend   int64            `json:"settlement_pending"`
	LedgerBalanced   bool             `json:"ledger_balanced"`
}

func coreSummary(ctx context.Context, token, runID string) summary {
	st, raw, _ := send(ctx, http.MethodGet, coreURL+"/lab/runs/"+runID+"/summary", token, nil, nil)
	if st != http.StatusOK {
		fmt.Printf("   resumo do core: %d %.200s\n", st, raw)
	}
	var s summary
	_ = json.Unmarshal(raw, &s)
	return s
}

func auditCount(ctx context.Context, token, runID string) int64 {
	_, raw, _ := send(ctx, http.MethodGet, auditURL+"/audit/count?event_type=pix.transfer.decided&simulation_run_id="+runID, token, nil, nil)
	var c struct {
		Count int64 `json:"count"`
	}
	_ = json.Unmarshal(raw, &c)
	return c.Count
}

// waitConsistent espera o core decidir tudo, publicar os eventos e a auditoria gravá-los.
func waitConsistent(ctx context.Context, token, runID string, want int64, wait time.Duration) (summary, int64) {
	var s summary
	var audited int64
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		s = coreSummary(ctx, token, runID)
		audited = auditCount(ctx, token, runID)
		if s.Transfers >= want && s.PendingStepUp == 0 && s.ByStatus["PENDING_EVALUATION"] == 0 &&
			s.DecidedPublished == s.Transfers && audited == s.Transfers {
			break
		}
		time.Sleep(2 * time.Second)
	}
	return s, audited
}

func fase1(ctx context.Context, token string, n int) {
	fmt.Println("Fase 1: core, antifraude, SPI e simulador")
	fmt.Println(stringsRepeat("-", 60))
	if !ensureSmokeAccount(ctx, token) {
		return
	}

	// Idempotência: a mesma chave duas vezes devolve a mesma transferência sem novo lançamento.
	runID := uuid4()
	key := "smoke-" + uuid4()
	st1, t1, _, raw := pix(ctx, token, key, runID, 100)
	step(st1 == http.StatusCreated && t1.TransferID != "", "PIX criado no core: %d %s decisão=%s (%.100s)", st1, t1.Status, deref(t1.Decision), raw)
	before := getTransfer(ctx, token, t1.TransferID)
	st2, t2, h2, _ := pix(ctx, token, key, runID, 100)
	after := getTransfer(ctx, token, t1.TransferID)
	step(st2 < 300 && t2.TransferID == t1.TransferID && h2.Get("Idempotent-Replayed") == "true",
		"mesma Idempotency-Key devolve a mesma transferência (%d, replay=%s)", st2, h2.Get("Idempotent-Replayed"))
	step(len(after.Entries) == len(before.Entries), "repetição não criou lançamentos (%d antes, %d depois)", len(before.Entries), len(after.Entries))
	st3, _, _, _ := pix(ctx, token, key, runID, 999)
	step(st3 == http.StatusUnprocessableEntity, "mesma chave com outro corpo é recusada com 422 (recebido %d)", st3)
	s, audited := waitConsistent(ctx, token, runID, 1, 40*time.Second)
	step(s.Transfers == 1 && audited == 1, "uma transferência, um pix.transfer.decided na auditoria (core=%d auditoria=%d)", s.Transfers, audited)

	// Execução do simulador: total do core igual ao da auditoria, razão balanceado e placar.
	// Execuções curtas usam mais fraude para o placar ter cenários; a de 10 mil usa os 3%
	// padrão (baseline de 2 a 5% de fraude).
	tps, ratio := 50.0, 0.15
	if n >= 2000 {
		tps, ratio = 120, 0.03
	}
	req := map[string]any{"mode": "continuous", "tps": tps, "total_transfers": n, "seed": 42, "fraud_ratio": ratio,
		"scenario_ids": []string{}, "step_up_mode": "auto"}
	st, raw, _ := send(ctx, http.MethodPost, simulatorURL+"/runs", token, req, nil)
	var run struct {
		RunID string `json:"run_id"`
	}
	_ = json.Unmarshal(raw, &run)
	step(st == http.StatusCreated && run.RunID != "", "execução de %d transações iniciada no simulador a %.0f TPS, fraude %.0f%% (%d %.60s)",
		n, tps, ratio*100, st, raw)
	if run.RunID == "" {
		return
	}
	started := time.Now()
	var row struct {
		Status         string `json:"status"`
		Sent, Answered int
		Errors         int `json:"errors"`
	}
	for {
		_, raw, _ = send(ctx, http.MethodGet, simulatorURL+"/runs/"+run.RunID, token, nil, nil)
		_ = json.Unmarshal(raw, &row)
		if row.Status != "running" && row.Status != "paused" && row.Status != "" {
			break
		}
		if ctx.Err() != nil {
			break
		}
		time.Sleep(2 * time.Second)
	}
	step(row.Status == "completed" && row.Errors == 0, "execução %s terminou: status=%s enviadas=%d respondidas=%d erros=%d em %s",
		run.RunID, row.Status, row.Sent, row.Answered, row.Errors, time.Since(started).Round(time.Second))

	// Placar primeiro: dele sai quantas transferências o core aceitou (as recusadas na
	// validação, como saldo insuficiente, voltam 4xx e não viram transferência).
	st, raw, _ = send(ctx, http.MethodGet, simulatorURL+"/runs/"+run.RunID+"/scoreboard", token, nil, nil)
	var sb struct {
		DetectionRate     *float64 `json:"detection_rate"`
		FalsePositiveRate *float64 `json:"false_positive_rate"`
		Latency           struct {
			P50 *float64 `json:"p50_ms"`
			P99 *float64 `json:"p99_ms"`
		} `json:"latency"`
		Matrix []struct {
			Decision string `json:"decision"`
			Count    int64  `json:"count"`
		} `json:"matrix"`
		Scenarios []struct {
			ScenarioID string           `json:"scenario_id"`
			Label      string           `json:"label"`
			Count      int64            `json:"count"`
			ByDecision map[string]int64 `json:"by_decision"`
		} `json:"scenarios"`
	}
	_ = json.Unmarshal(raw, &sb)
	var accepted, refused int64
	for _, c := range sb.Matrix {
		if c.Decision == "REJEITADA_NO_CORE" || c.Decision == "ERRO" {
			refused += c.Count
		} else {
			accepted += c.Count
		}
	}

	s, audited = waitConsistent(ctx, token, run.RunID, accepted, 90*time.Second)
	step(s.Transfers == accepted && s.Transfers > 0, "core registrou %d transferências da execução (simulador: %d aceitas, %d recusadas na validação)",
		s.Transfers, accepted, refused)
	step(s.DecidedPublished == s.Transfers && audited == s.Transfers,
		"nenhum evento perdido: core=%d publicados=%d auditoria=%d", s.Transfers, s.DecidedPublished, audited)
	step(s.LedgerBalanced, "razão da execução balanceado (débitos = créditos)")
	fmt.Printf("   status no core: %v\n   decisões: %v\n", s.ByStatus, s.ByDecision)

	step(st == http.StatusOK && sb.Latency.P50 != nil && sb.Latency.P99 != nil && len(sb.Scenarios) > 0,
		"placar: p50=%sms p99=%sms detecção=%s falso positivo=%s", fnum(sb.Latency.P50), fnum(sb.Latency.P99),
		pct(sb.DetectionRate), pct(sb.FalsePositiveRate))
	for _, sc := range sb.Scenarios {
		fmt.Printf("   %-26s %-6s %5d  %v\n", sc.ScenarioID, sc.Label, sc.Count, sc.ByDecision)
	}
	fmt.Printf("   UI: http://localhost:5174 (execução %s)\n", run.RunID)
}

// notEvaluated roda com o antifraude parado: tudo sai NOT_EVALUATED e aprovado.
func notEvaluated(ctx context.Context, token string) {
	fmt.Println("Antifraude fora do ar: o core aprova como NOT_EVALUATED")
	fmt.Println(stringsRepeat("-", 60))
	if !ensureSmokeAccount(ctx, token) {
		return
	}
	runID := uuid4()
	const n = 20
	okCount, reasons := 0, map[string]int{}
	for range n {
		st, t, _, raw := pix(ctx, token, "smoke-"+uuid4(), runID, 100)
		if st == http.StatusCreated && deref(t.Decision) == "NOT_EVALUATED" && t.Status == "COMPLETED" {
			okCount++
			reasons[deref(t.NotEvaluatedReason)]++
		} else {
			fmt.Printf("   inesperado: %d %.160s\n", st, raw)
		}
	}
	step(okCount == n, "%d de %d transferências aprovadas como NOT_EVALUATED (motivos %v)", okCount, n, reasons)
	s, audited := waitConsistent(ctx, token, runID, n, 40*time.Second)
	step(s.Transfers == n && audited == n && s.LedgerBalanced,
		"core=%d auditoria=%d, razão balanceado=%v", s.Transfers, audited, s.LedgerBalanced)
}

func deref(s *string) string {
	if s == nil {
		return "-"
	}
	return *s
}

func fnum(f *float64) string {
	if f == nil {
		return "-"
	}
	return fmt.Sprintf("%.1f", *f)
}

func pct(f *float64) string {
	if f == nil {
		return "-"
	}
	return fmt.Sprintf("%.1f%%", *f*100)
}

func stringsRepeat(s string, n int) string { return string(bytes.Repeat([]byte(s), n)) }
