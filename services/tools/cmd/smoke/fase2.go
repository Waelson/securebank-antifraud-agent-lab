package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/config"
)

var mlflowURL = config.String("MLFLOW_URL", "http://mlflow:5000")

// fase2 confere o critério de pronto do motor com ML:
//   - o MLflow tem um champion registrado com AUC-PR, recall e valor salvo, os critérios
//     de alertas (<= 5%) e recall (>= 85%) cumpridos no teste e o cenário fora do treino medido;
//   - numa execução do simulador, o antifraude decide com o modelo (model_version do
//     registry), quase nada sai NOT_EVALUATED, o p99 do /fraud/evaluate fica abaixo de 150 ms
//     e, depois de aquecer o feature store, os alertas no tráfego normal ficam baixos.
func fase2(ctx context.Context, token string, n int) {
	fmt.Println("Fase 2: motor antifraude com ML")
	fmt.Println(stringsRepeat("-", 60))

	// 1. Registry do MLflow (API REST, sem autenticação no laboratório).
	var alias struct {
		ModelVersion struct {
			Version string `json:"version"`
			RunID   string `json:"run_id"`
		} `json:"model_version"`
	}
	st, raw := mlflowGet(ctx, "/api/2.0/mlflow/registered-models/alias?name=antifraude-xgb&alias=champion", &alias)
	step(st == http.StatusOK && alias.ModelVersion.Version != "", "MLflow: champion antifraude-xgb v%s registrado (%d %.80s)",
		alias.ModelVersion.Version, st, raw)
	if alias.ModelVersion.RunID != "" {
		var run struct {
			Run struct {
				Data struct {
					Metrics []struct {
						Key   string  `json:"key"`
						Value float64 `json:"value"`
					} `json:"metrics"`
				} `json:"data"`
			} `json:"run"`
		}
		mlflowGet(ctx, "/api/2.0/mlflow/runs/get?run_id="+url.QueryEscape(alias.ModelVersion.RunID), &run)
		m := map[string]float64{}
		for _, x := range run.Run.Data.Metrics {
			m[x.Key] = x.Value
		}
		_, hasHoldout := m["holdout_recall_stop"]
		step(m["test_aucpr"] > 0 && m["test_valor_salvo_brl"] > 0 && hasHoldout,
			"MLflow: AUC-PR=%.3f recall no bloqueio=%.1f%% alertas=%.2f%% valor salvo=R$ %.0f no teste; cenário fora do treino: recall %.1f%%",
			m["test_aucpr"], m["test_recall_stop"]*100, m["test_alert_rate"]*100, m["test_valor_salvo_brl"], m["holdout_recall_stop"]*100)
		step(m["criterio_alertas_ok"] == 1 && m["criterio_recall_ok"] == 1,
			"critério das faixas no teste: no máximo 5%% marcadas (%.2f%%) e recall de pelo menos 85%% (%.1f%%)",
			m["test_alert_rate"]*100, m["test_recall_stop"]*100)
	}

	// 2. Aquecimento: o feature store começa vazio, e cliente sem histórico é "recebedor
	// novo, aparelho novo" em toda transação. Um treino com 90 dias de histórico não
	// reconhece esse cliente (é o cold start de qualquer feature store), então antes da
	// medição passa tráfego só legítimo pelo caminho real. O relógio simulado continua
	// de uma execução para a outra, então a medição vem logo depois.
	warm := envInt("SMOKE_WARMUP", 3000)
	if warm > 0 {
		id := startRun(ctx, token, map[string]any{"mode": "continuous", "tps": 200, "total_transfers": warm, "seed": 99,
			"fraud_ratio": 0, "scenario_ids": []string{}, "step_up_mode": "auto"})
		step(id != "", "aquecimento do feature store: %d transações legítimas", warm)
		waitRun(ctx, token, id)
		waitConsistent(ctx, token, id, int64(warm)*9/10, 60*time.Second)
		// O core ainda liquida o aquecimento no SPI em lotes: medir com essa fila rodando
		// mede a disputa de CPU (no CI, NOT_EVALUATED em rajadas), não a inferência.
		deadline := time.Now().Add(2 * time.Minute)
		for time.Now().Before(deadline) && coreSummary(ctx, token, id).SettlementPend > 0 {
			time.Sleep(2 * time.Second)
		}
	}

	// 3. Tráfego do simulador passando pelo gateway, Redis e inferência.
	tps := 120.0
	runID := startRun(ctx, token, map[string]any{"mode": "continuous", "tps": tps, "total_transfers": n, "seed": 4242,
		"fraud_ratio": 0.03, "scenario_ids": []string{}, "step_up_mode": "auto"})
	step(runID != "", "execução de %d transações a %.0f TPS iniciada", n, tps)
	if runID == "" {
		return
	}
	waitRun(ctx, token, runID)
	waitConsistent(ctx, token, runID, int64(n)*9/10, 60*time.Second)
	_, raw, _ = send(ctx, http.MethodGet, simulatorURL+"/runs/"+runID+"/scoreboard", token, nil, nil)
	var sb struct {
		DetectionRate     *float64 `json:"detection_rate"`
		FalsePositiveRate *float64 `json:"false_positive_rate"`
		FraudLatency      struct {
			P50 *float64 `json:"p50_ms"`
			P99 *float64 `json:"p99_ms"`
		} `json:"fraud_latency"`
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
	var total, notEval int64
	for _, c := range sb.Matrix {
		if c.Decision == "REJEITADA_NO_CORE" || c.Decision == "ERRO" {
			continue
		}
		total += c.Count
		if c.Decision == "NOT_EVALUATED" {
			notEval += c.Count
		}
	}
	step(total > 0 && float64(notEval) <= 0.01*float64(total), "o modelo respondeu: %d de %d avaliações sem NOT_EVALUATED", total-notEval, total)
	// Alertas no tráfego legítimo depois do aquecimento: o mesmo critério do teste offline
	// (no máximo 5%), com folga para o histórico curto do feature store.
	var legit, legitAlert int64
	for _, sc := range sb.Scenarios {
		if sc.ScenarioID != "trafego-normal" {
			continue
		}
		for d, c := range sc.ByDecision {
			switch d {
			case "APPROVED":
				legit += c
			case "APPROVED_FLAGGED", "STEP_UP", "BLOCKED":
				legit += c
				legitAlert += c
			}
		}
	}
	step(legit > 0 && float64(legitAlert) <= 0.08*float64(legit), "alertas no tráfego normal: %.1f%% (%d de %d), até 8%%",
		100*float64(legitAlert)/float64(max(legit, 1)), legitAlert, legit)
	step(sb.FraudLatency.P99 != nil && *sb.FraudLatency.P99 < 150, "p99 do /fraud/evaluate visto pelo core: %sms (p50 %sms), abaixo de 150 ms",
		fnum(sb.FraudLatency.P99), fnum(sb.FraudLatency.P50))

	// 4. A decisão saiu do modelo do registry (model_version no log da execução).
	_, raw, _ = send(ctx, http.MethodGet, simulatorURL+"/runs/"+runID+"/transfers?limit=200", token, nil, nil)
	versions := map[string]int{}
	var lines []struct {
		ModelVersion *string `json:"model_version"`
	}
	if json.Unmarshal(raw, &lines) == nil {
		for _, it := range lines {
			versions[deref(it.ModelVersion)]++
		}
	}
	fromModel := 0
	for v, c := range versions {
		if strings.HasPrefix(v, "antifraude-xgb/") {
			fromModel += c
		}
	}
	step(fromModel > 0, "decisões com o modelo do registry: %v", versions)
	fmt.Printf("   detecção=%s falso positivo=%s\n", pct(sb.DetectionRate), pct(sb.FalsePositiveRate))
	for _, sc := range sb.Scenarios {
		fmt.Printf("   %-26s %-6s %5d  %v\n", sc.ScenarioID, sc.Label, sc.Count, sc.ByDecision)
	}
	fmt.Printf("   MLflow: http://localhost:5000  ·  comparar com o challenger: make ml-compare RUN=%s\n", runID)
}

// startRun cria uma execução no simulador e devolve o run_id ("" se falhar).
func startRun(ctx context.Context, token string, req map[string]any) string {
	st, raw, _ := send(ctx, http.MethodPost, simulatorURL+"/runs", token, req, nil)
	var run struct {
		RunID string `json:"run_id"`
	}
	_ = json.Unmarshal(raw, &run)
	if st != http.StatusCreated {
		fmt.Printf("   simulador respondeu %d: %.200s\n", st, raw)
		return ""
	}
	return run.RunID
}

// waitRun espera a execução sair de running/paused.
func waitRun(ctx context.Context, token, id string) {
	for id != "" && ctx.Err() == nil {
		var row struct {
			Status string `json:"status"`
		}
		_, raw, _ := send(ctx, http.MethodGet, simulatorURL+"/runs/"+id, token, nil, nil)
		_ = json.Unmarshal(raw, &row)
		if row.Status != "running" && row.Status != "paused" && row.Status != "" {
			return
		}
		time.Sleep(2 * time.Second)
	}
}

func envInt(name string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(name)); err == nil {
		return v
	}
	return def
}

func mlflowGet(ctx context.Context, path string, out any) (int, []byte) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, mlflowURL+path, nil)
	resp, err := hc.Do(req)
	if err != nil {
		return 0, []byte(err.Error())
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	_ = json.Unmarshal(raw, out)
	return resp.StatusCode, raw
}
