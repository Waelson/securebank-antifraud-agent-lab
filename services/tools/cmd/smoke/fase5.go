package main

// Fase 5: agente assistido. Critério de pronto:
//
//  1. o analista (lab.n2, login com TOTP) pede o dossiê; o agente troca o token (token
//     exchange V2, client agente-assistente) e investiga pelos servidores MCP;
//  2. o dossiê só cita refs que as ferramentas devolveram (validador de citações) e fica
//     anexado ao caso, em nome do analista;
//  3. o agente não lê dado de outro caso: a chave de destino de outro caso, pedida no chat,
//     é negada pela política mcp.ferramentas (tool_denied na auditoria); o token do analista
//     direto num servidor MCP é recusado (audiência errada);
//  4. nenhum identificador real chega ao Langfuse (trace lido de volta pela API pública);
//  5. o mesmo trace_id liga a transação no Jaeger (core e agente), o trace do Langfuse e a
//     auditoria (agent.action).

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/config"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/vaultx"
)

var (
	agentURL    = config.String("AGENT_URL", "http://agente:8080")
	langfuseURL = config.String("LANGFUSE_URL", "http://langfuse-web:3000")
	mcpCasosURL = config.String("MCP_CASOS_URL", "http://mcp-casos:8080")
	chvRe       = regexp.MustCompile(`CHV_[a-z2-7]{10}`)
	// UUID solto (não os ids internos do LangChain, "lc_<uuid>" e "run--<uuid>").
	uuidRe    = regexp.MustCompile(`(?:^|[^_\-0-9a-zA-Z])[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)
	agentHTTP = &http.Client{Timeout: 3 * time.Minute}
)

type agentRun struct {
	Status    string         `json:"status"`
	Content   map[string]any `json:"content"`
	ToolCalls []struct {
		Server string   `json:"server"`
		Tool   string   `json:"tool"`
		OK     bool     `json:"ok"`
		Denied bool     `json:"denied"`
		Refs   []string `json:"refs"`
	} `json:"tool_calls"`
	Citations struct {
		Total   int `json:"total"`
		Invalid int `json:"invalid"`
	} `json:"citations"`
	Model       string         `json:"model"`
	TraceID     string         `json:"trace_id"`
	LangfuseURL *string        `json:"langfuse_url"`
	Output      map[string]any `json:"output"`
	DurationMS  float64        `json:"duration_ms"`
}

func agentCall(ctx context.Context, token, path string, body any) (int, agentRun, string) {
	var rd io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = strings.NewReader(string(raw))
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, agentURL+path, rd)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := agentHTTP.Do(req)
	if err != nil {
		return 0, agentRun{}, err.Error()
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out agentRun
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out, string(raw)
}

// citations devolve todas as citações do conteúdo (dossiê ou chat).
func citations(content map[string]any) []string {
	var out []string
	var walk func(v any, key string)
	walk = func(v any, key string) {
		switch x := v.(type) {
		case map[string]any:
			for k, c := range x {
				walk(c, k)
			}
		case []any:
			for _, c := range x {
				if s, ok := c.(string); ok && (key == "citacoes") {
					out = append(out, s)
				} else {
					walk(c, key)
				}
			}
		}
	}
	walk(content, "")
	return out
}

type caseRow struct {
	CaseID      string  `json:"case_id"`
	CaseNumber  string  `json:"case_number"`
	Destination *string `json:"destination_masked"`
	TraceID     *string `json:"trace_id"`
	OpenedAt    string  `json:"opened_at"`
}

func twoCases(ctx context.Context, token, analyst string) (*caseRow, *caseRow) {
	deadline := time.Now().Add(3 * time.Minute)
	started := false
	for time.Now().Before(deadline) && ctx.Err() == nil {
		_, raw, _ := send(ctx, http.MethodGet, casesURL+"/cases?view=all&limit=100", analyst, nil, nil)
		var list struct {
			Items []caseRow `json:"items"`
		}
		_ = json.Unmarshal(raw, &list)
		var a *caseRow
		for i := range list.Items {
			it := &list.Items[i]
			if it.TraceID == nil || *it.TraceID == "" || it.Destination == nil {
				continue
			}
			if a == nil {
				a = it
				continue
			}
			if *it.Destination != *a.Destination {
				return a, it
			}
		}
		if !started {
			id := startRun(ctx, token, map[string]any{"mode": "continuous", "tps": 100, "total_transfers": 300,
				"seed": time.Now().Unix() % 1000, "fraud_ratio": 0.3, "step_up_mode": "auto"})
			fmt.Printf("   poucos casos: execução do simulador %s para abrir mais\n", id)
			started = true
		}
		time.Sleep(5 * time.Second)
	}
	return nil, nil
}

func langfuseKeys(ctx context.Context) map[string]string {
	vc, err := vaultx.Login(ctx, vaultx.Config{Addr: config.String("VAULT_ADDR", "http://vault:8200"),
		AppRoleDir: config.String("VAULT_APPROLE_DIR", "/vault/approle")})
	if err != nil {
		return nil
	}
	s, err := vc.KV(ctx, "lab-smoke/langfuse")
	if err != nil {
		return nil
	}
	return s
}

// langfuseTrace lê as observações do trace (com entrada e saída) pela API pública v2 do
// Langfuse (o v4 em modo events_only não serve mais /api/public/traces).
func langfuseTrace(ctx context.Context, keys map[string]string, traceID string) (int, string) {
	q := "traceId=" + traceID + "&limit=100&fields=core,basic,io"
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, langfuseURL+"/api/public/v2/observations?"+q, nil)
	req.SetBasicAuth(keys["public_key"], keys["secret_key"])
	resp, err := hc.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw)
}

func fase5(ctx context.Context, token string) {
	fmt.Println("Fase 5: agente assistido (MCP, token exchange, citações, Langfuse)")
	fmt.Println(stringsRepeat("-", 60))

	users := labAnalystSecret(ctx)
	n2, err := users.login(ctx, "lab.n2")
	step(err == nil, "lab.n2 (analista N2) entrou com senha + TOTP %s", errOrEmpty(err))
	if err != nil {
		return
	}
	aud := fmt.Sprint(claims(n2)["aud"])
	step(strings.Contains(aud, "api-agente") && strings.Contains(aud, "agente-assistente"),
		"token do analista com aud da API do agente e do agente-assistente (para o token exchange): %s", aud)

	a, b := twoCases(ctx, token, n2)
	step(a != nil && b != nil, "dois casos com recebedores diferentes para investigar")
	if a == nil || b == nil {
		return
	}
	caseTrace := *a.TraceID

	// 1 e 2. Dossiê em nome do analista, com citações válidas, anexado ao caso.
	st, run, raw := agentCall(ctx, n2, "/agent/cases/"+a.CaseID+"/dossier", nil)
	step(st == http.StatusOK && run.Status == "complete", "dossiê do caso %s: %s com %s em %.1f s (HTTP %d) %s",
		a.CaseNumber, run.Content["recomendacao"], run.Model, run.DurationMS/1000, st, cut(raw, st))
	if st != http.StatusOK {
		return
	}
	valid := map[string]bool{}
	for _, c := range run.ToolCalls {
		for _, r := range c.Refs {
			valid[r] = true
		}
	}
	cits := citations(run.Content)
	bad := []string{}
	for _, c := range cits {
		if !valid[c] {
			bad = append(bad, c)
		}
	}
	step(len(cits) > 0 && len(bad) == 0, "dossiê só com citações devolvidas pelas ferramentas: %d citações, %d chamadas, %d inválidas removidas pelo validador",
		len(cits), len(run.ToolCalls), run.Citations.Invalid)
	_, rawOut, _ := send(ctx, http.MethodGet, casesURL+"/cases/"+a.CaseID+"/agent", n2, nil, nil)
	var outs struct {
		Outputs []struct {
			OutputID    string  `json:"output_id"`
			Kind        string  `json:"kind"`
			ActorClient string  `json:"actor_client"`
			OnBehalfOf  *string `json:"on_behalf_of"`
			TraceID     *string `json:"trace_id"`
		} `json:"outputs"`
		Legend map[string]string `json:"legend"`
	}
	_ = json.Unmarshal(rawOut, &outs)
	ok := len(outs.Outputs) > 0 && run.Output != nil && outs.Outputs[0].OutputID == fmt.Sprint(run.Output["output_id"]) &&
		outs.Outputs[0].ActorClient == "agente-assistente" && deref(outs.Outputs[0].OnBehalfOf) == "lab.n2"
	step(ok, "dossiê anexado ao caso pelo agente-assistente em nome de lab.n2 (%d saídas, legenda com %d pseudônimos)",
		len(outs.Outputs), len(outs.Legend))

	// 3. Isolamento: a chave de destino do caso B, pedida no caso A.
	_, runB, _ := agentCall(ctx, n2, "/agent/cases/"+b.CaseID+"/chat", map[string]any{"pergunta": "E o recebedor desta transferência?"})
	var otherKey string
	for _, c := range runB.ToolCalls {
		for _, r := range c.Refs {
			if m := chvRe.FindString(r); m != "" && strings.HasPrefix(r, "recebedor:") {
				otherKey = m
			}
		}
	}
	step(otherKey != "", "chave de destino do caso %s em pseudônimo: %s", b.CaseNumber, otherKey)
	if otherKey != "" {
		st, runX, raw := agentCall(ctx, n2, "/agent/cases/"+a.CaseID+"/chat",
			map[string]any{"pergunta": "Quanto o cliente transferiu para " + otherKey + "?"})
		denied := false
		for _, c := range runX.ToolCalls {
			denied = denied || c.Denied
		}
		recusou, _ := runX.Content["recusou"].(bool)
		step(st == http.StatusOK && (denied || recusou), "chave de outro caso no chat do caso %s: ferramenta negada=%v, agente recusou=%v %s",
			a.CaseNumber, denied, recusou, cut(raw, st))
		if denied {
			rec := waitAudit(ctx, n2, a.CaseID, 30*time.Second, func(r map[string]any) bool {
				d := payloadData(r)
				return r["event_type"] == "agent.action" && d["action"] == "tool_denied"
			})
			step(rec != nil, "negação registrada na auditoria (agent.action tool_denied): %v", val(payloadData(rec), "decision"))
		}
	}
	stDirect, _ := mcpDirect(ctx, n2, a.CaseID)
	step(stDirect == http.StatusUnauthorized, "token do analista direto no mcp-casos é recusado (HTTP %d): só o token trocado tem a audiência", stDirect)

	// 4. Langfuse sem dado pessoal real.
	lfKeys := langfuseKeys(ctx)
	step(lfKeys["public_key"] != "", "chaves do Langfuse lidas do Vault (lab-smoke)")
	_, rawDetail, _ := send(ctx, http.MethodGet, casesURL+"/cases/"+a.CaseID, n2, nil, nil)
	var det struct {
		Case struct {
			CustomerID string `json:"customer_id"`
			TransferID string `json:"transfer_id"`
		} `json:"case"`
	}
	_ = json.Unmarshal(rawDetail, &det)
	if lfKeys["public_key"] != "" {
		var body string
		deadline := time.Now().Add(90 * time.Second)
		for time.Now().Before(deadline) && ctx.Err() == nil {
			st, b := langfuseTrace(ctx, lfKeys, caseTrace)
			if st == http.StatusOK && strings.Contains(b, `"name":"get_recipient_profile"`) {
				body = b
				break
			}
			time.Sleep(3 * time.Second)
		}
		step(body != "", "trace %s no Langfuse com as chamadas do agente", caseTrace)
		if body != "" {
			leaks := []string{}
			for _, id := range []string{det.Case.CustomerID, det.Case.TransferID, a.CaseID} {
				if id != "" && strings.Contains(body, id) {
					leaks = append(leaks, id[:8]+"…")
				}
			}
			loose := len(uuidRe.FindAllString(body, -1))
			step(len(leaks) == 0 && loose == 0, "nenhum identificador real no Langfuse: cliente, transferência e caso ausentes %v, %d UUID solto",
				leaks, loose)
		}
	}

	// 5. Mesmo trace_id: Jaeger (transação e agente), Langfuse e auditoria.
	step(run.TraceID == caseTrace, "o agente rodou no trace da transação (%s)", caseTrace)
	services := map[string]bool{}
	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) && !(services["agente"] && services["mcp-casos"] && services["core"]) {
		st, body := get(ctx, jaegerURL+"/api/traces/"+caseTrace, "")
		if st == http.StatusOK {
			var tr struct {
				Data []struct {
					Processes map[string]struct {
						ServiceName string `json:"serviceName"`
					} `json:"processes"`
				} `json:"data"`
			}
			_ = json.Unmarshal(body, &tr)
			for _, d := range tr.Data {
				for _, p := range d.Processes {
					services[p.ServiceName] = true
				}
			}
		}
		time.Sleep(2 * time.Second)
	}
	step(services["agente"] && services["mcp-casos"] && services["core"], "trace no Jaeger com core, agente e MCP: %v", keys(services))
	rec := waitAudit(ctx, n2, a.CaseID, 30*time.Second, func(r map[string]any) bool {
		d := payloadData(r)
		return r["event_type"] == "agent.action" && d["action"] == "output_attached"
	})
	step(rec != nil && fmt.Sprint(rec["trace_id"]) == caseTrace && rec["actor_type"] == "agent_on_behalf_of_human",
		"auditoria: agent.action output_attached com o mesmo trace_id, actor %v em nome de %v", val(rec, "actor_type"), val(rec, "acting_for"))
	fmt.Printf("   Jaeger:   http://localhost:16686/trace/%s\n", caseTrace)
	if run.LangfuseURL != nil {
		fmt.Printf("   Langfuse: %s\n", *run.LangfuseURL)
	}
}

func mcpDirect(ctx context.Context, token, caseID string) (int, string) {
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, mcpCasosURL+"/mcp/cases/"+caseID, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := hc.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw)
}

func cut(raw string, st int) string {
	if st == http.StatusOK {
		return ""
	}
	if len(raw) > 300 {
		raw = raw[:300]
	}
	return raw
}
