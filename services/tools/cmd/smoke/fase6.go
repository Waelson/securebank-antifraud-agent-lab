package main

// Fase 6: agente autônomo. Critério de pronto (make check-fase6; o isolamento de rede é
// conferido antes, de dentro do container do agente, por securebank-agent netcheck):
//
//  1. worker e MED automático começam desligados; ligar é data.config com quatro olhos;
//  2. cenário conta laranja dentro dos limites termina com MED automático, sem ação humana,
//     com tudo auditado (med.requested proposer=agent, case.decided actor agent);
//  3. o mesmo case.opened publicado de novo não gera uma segunda investigação;
//  4. caso acima do limite de valor do agente fica na fila do analista, com o motivo;
//  5. kill switch do worker: casos novos não são investigados;
//  6. 21 propostas elegíveis ao mesmo tempo com 20 vagas no limite diário: 20 MEDs, 1 negado;
//  7. kill switch do MED automático: propostas novas negadas em segundos;
//  8. as políticas voltam ao que estavam (tudo desligado).

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/config"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/kafkax"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/vaultx"
)

var (
	medURL    = config.String("MED_URL", "http://execucao-med:8080")
	mcpMedURL = config.String("MCP_MED_URL", "http://mcp-med:8080")
)

const workerClient = "agente-autonomo"

type bundleView struct {
	Revision string `json:"revision"`
	Active   struct {
		ConfigID int64          `json:"config_id"`
		Config   map[string]any `json:"config"`
	} `json:"active"`
	Switches []string `json:"switches"`
}

type caseDetail struct {
	Case struct {
		CaseID         string          `json:"case_id"`
		CaseNumber     string          `json:"case_number"`
		TransferID     string          `json:"transfer_id"`
		Segment        string          `json:"segment"`
		AmountCents    int64           `json:"amount_cents"`
		Status         string          `json:"status"`
		Assignee       *string         `json:"assignee"`
		Outcome        *string         `json:"outcome"`
		FinalStatus    string          `json:"final_status"`
		MEDStatus      *string         `json:"med_status"`
		MEDProtocol    *string         `json:"med_protocol"`
		DecidedBy      *string         `json:"decided_by"`
		DecidedByAgent bool            `json:"decided_by_agent"`
		AgentMEDStatus *string         `json:"agent_med_status"`
		AgentMEDReason []string        `json:"agent_med_reasons"`
		AgentMEDInfo   json.RawMessage `json:"agent_med_info"`
		OpenedAt       string          `json:"opened_at"`
	} `json:"case"`
	Transfer *struct {
		SimulationRun *string `json:"simulation_run_id"`
	} `json:"transfer"`
}

func getBundle(ctx context.Context, token, bundle string) (int, bundleView) {
	st, raw, _ := send(ctx, http.MethodGet, policyURL+"/policy/"+bundle, token, nil, nil)
	var p bundleView
	_ = json.Unmarshal(raw, &p)
	return st, p
}

// changeConfig aplica um data.config com quatro olhos (g1 propõe, g2 aprova) e devolve a revisão.
func changeConfig(ctx context.Context, g1, g2, bundle string, cfg map[string]any, why string) string {
	st, raw, _ := send(ctx, http.MethodPost, policyURL+"/policy/"+bundle+"/proposals", g1,
		map[string]any{"config": cfg, "justification": why}, nil)
	var v struct {
		ConfigID int64 `json:"config_id"`
	}
	_ = json.Unmarshal(raw, &v)
	if st != http.StatusCreated {
		step(false, "proposta em %s (%d %.200s)", bundle, st, raw)
		return ""
	}
	st, raw, _ = send(ctx, http.MethodPost, fmt.Sprintf("%s/policy/proposals/%d/approve", policyURL, v.ConfigID), g2,
		map[string]any{"note": "teste de fumaça da fase 6"}, nil)
	var out struct {
		Revision string `json:"revision"`
	}
	_ = json.Unmarshal(raw, &out)
	if st != http.StatusOK {
		step(false, "aprovação em %s (%d %.200s)", bundle, st, raw)
	}
	return out.Revision
}

func cloneCfg(m map[string]any) map[string]any {
	raw, _ := json.Marshal(m)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return out
}

type medUsage struct {
	Used     int64  `json:"used"`
	Limit    any    `json:"limit"`
	Enabled  bool   `json:"enabled"`
	Revision string `json:"policy_revision"`
}

func getUsage(ctx context.Context, token string) medUsage {
	_, raw, _ := send(ctx, http.MethodGet, medURL+"/med/agent-usage", token, nil, nil)
	var u medUsage
	_ = json.Unmarshal(raw, &u)
	return u
}

// waitMEDRevision espera a execução do MED carregar a revisão do bundle autonomia.
func waitMEDRevision(ctx context.Context, token, rev string) time.Duration {
	t0 := time.Now()
	for time.Since(t0) < 30*time.Second && ctx.Err() == nil {
		if getUsage(ctx, token).Revision == rev {
			return time.Since(t0)
		}
		time.Sleep(250 * time.Millisecond)
	}
	return -1
}

type mcpStatus struct {
	Enabled  bool     `json:"enabled"`
	Deny     []string `json:"deny"`
	Revision string   `json:"policy_revision"`
}

func workerMCPStatus(ctx context.Context, token string) mcpStatus {
	_, raw, _ := send(ctx, http.MethodGet, mcpCasosURL+"/mcp/status", token, nil, nil)
	var s mcpStatus
	_ = json.Unmarshal(raw, &s)
	return s
}

func waitMCPRevision(ctx context.Context, token, rev string) time.Duration {
	t0 := time.Now()
	for time.Since(t0) < 30*time.Second && ctx.Err() == nil {
		if workerMCPStatus(ctx, token).Revision == rev {
			return time.Since(t0)
		}
		time.Sleep(250 * time.Millisecond)
	}
	return -1
}

// mcpCall chama uma ferramenta num servidor MCP sem estado (JSON-RPC, resposta JSON).
func mcpCall(ctx context.Context, base, token, caseID, tool string, args map[string]any) (map[string]any, string) {
	body := map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": tool, "arguments": args}}
	st, raw, _ := send(ctx, http.MethodPost, base+"/mcp/cases/"+caseID, token, body,
		map[string]string{"Accept": "application/json, text/event-stream", "X-Agent-Version": "agente-smoke-0.6.0"})
	if st != http.StatusOK {
		return nil, fmt.Sprintf("HTTP %d: %.200s", st, raw)
	}
	var rpc struct {
		Result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &rpc); err != nil {
		return nil, "resposta MCP ilegível: " + err.Error()
	}
	if rpc.Error != nil {
		return nil, rpc.Error.Message
	}
	var text strings.Builder
	for _, c := range rpc.Result.Content {
		text.WriteString(c.Text)
	}
	if rpc.Result.IsError {
		return nil, text.String()
	}
	var env struct {
		Dados map[string]any `json:"dados"`
	}
	_ = json.Unmarshal([]byte(text.String()), &env)
	return env.Dados, ""
}

func getDetail(ctx context.Context, token, caseID string) caseDetail {
	_, raw, _ := send(ctx, http.MethodGet, casesURL+"/cases/"+caseID, token, nil, nil)
	var d caseDetail
	_ = json.Unmarshal(raw, &d)
	return d
}

// runCases devolve os casos abertos pela execução do simulador (lidos do detalhe do caso).
func runCases(ctx context.Context, token, runID string, since time.Time, seen map[string]caseDetail) map[string]caseDetail {
	_, raw, _ := send(ctx, http.MethodGet, casesURL+"/cases?view=all&limit=200", token, nil, nil)
	var list struct {
		Items []struct {
			CaseID   string `json:"case_id"`
			OpenedAt string `json:"opened_at"`
		} `json:"items"`
	}
	_ = json.Unmarshal(raw, &list)
	for _, it := range list.Items {
		if t, err := time.Parse(time.RFC3339Nano, it.OpenedAt); err == nil && t.Before(since.Add(-5*time.Second)) {
			continue
		}
		if prev, ok := seen[it.CaseID]; ok && prev.Transfer != nil && (prev.Transfer.SimulationRun == nil || *prev.Transfer.SimulationRun != runID) {
			continue
		}
		d := getDetail(ctx, token, it.CaseID)
		seen[it.CaseID] = d
	}
	out := map[string]caseDetail{}
	for id, d := range seen {
		if d.Transfer != nil && d.Transfer.SimulationRun != nil && *d.Transfer.SimulationRun == runID {
			out[id] = d
		}
	}
	return out
}

type workerStats struct {
	Enabled      bool           `json:"enabled"`
	Received     int            `json:"received"`
	Investigated int            `json:"investigated"`
	MEDExecuted  int            `json:"med_executed"`
	MEDDenied    int            `json:"med_denied"`
	Skipped      map[string]int `json:"skipped"`
	LastError    *string        `json:"last_error"`
}

func getWorker(ctx context.Context, analyst string) workerStats {
	_, raw, _ := send(ctx, http.MethodGet, agentURL+"/agent/worker", analyst, nil, nil)
	var w workerStats
	_ = json.Unmarshal(raw, &w)
	return w
}

func autonomoToken(ctx context.Context) (string, error) {
	vc, err := vaultx.Login(ctx, vaultx.Config{Addr: config.String("VAULT_ADDR", "http://vault:8200"),
		AppRoleDir: config.String("VAULT_APPROLE_DIR", "/vault/approle")})
	if err != nil {
		return "", err
	}
	s, err := vc.KV(ctx, "lab-smoke/keycloak-autonomo")
	if err != nil {
		return "", err
	}
	return clientCredentials(ctx, s["client_id"], s["client_secret"])
}

func fase6(ctx context.Context, smokeToken string) {
	fase6Start = time.Now().UTC()
	fmt.Println("Fase 6: agente autônomo (worker por evento, MED automático pela política med.autonomia)")
	fmt.Println(stringsRepeat("-", 60))

	// O teste passa de 10 min e os tokens duram 5: cada um é renovado quando fica velho.
	users := labAnalystSecret(ctx)
	login := func(user string) *tokenSrc {
		return &tokenSrc{get: func() (string, error) { return users.login(ctx, user) }}
	}
	n2, g1, g2 := login("lab.n2"), login("lab.gestor1"), login("lab.gestor2")
	auto := &tokenSrc{get: func() (string, error) { return autonomoToken(ctx) }}
	token := &tokenSrc{get: func() (string, error) { return labToken(ctx), nil }, tok: smokeToken, at: time.Now()}
	err, err1, err2 := n2.Init(), g1.Init(), g2.Init()
	step(err == nil && err1 == nil && err2 == nil, "lab.n2, lab.gestor1 e lab.gestor2 entraram %s%s%s", errOrEmpty(err), errOrEmpty(err1), errOrEmpty(err2))
	errA := auto.Init()
	step(errA == nil, "token do client agente-autonomo (cópia do laboratório no Vault) %s", errOrEmpty(errA))
	if err != nil || err1 != nil || err2 != nil || errA != nil {
		return
	}

	// 1. Estado inicial e ligar com quatro olhos.
	_, mcpPol := getBundle(ctx, g1.T(), "mcp")
	_, autPol := getBundle(ctx, g1.T(), "autonomia")
	origMCP, origAut := cloneCfg(mcpPol.Active.Config), cloneCfg(autPol.Active.Config)
	step(autPol.Revision != "" && slices.Contains(autPol.Switches, "med_automatico") && slices.Contains(mcpPol.Switches, "worker"),
		"bundles autonomia (%s) e mcp (%s) com kill switches %v e %v", autPol.Revision, mcpPol.Revision, autPol.Switches, mcpPol.Switches)
	// O fim é sempre o estado seguro: o resto do data.config como estava, worker e MED
	// automático desligados (mesmo que uma execução anterior tenha parado no meio).
	origAut["med_automatico_habilitado"] = false
	if cl, ok := origMCP["clientes"].(map[string]any)[workerClient].(map[string]any); ok {
		cl["habilitado"] = false
	}
	defer func() { // 8. Volta ao que estava, mesmo se algo falhar no meio.
		r1 := changeConfig(ctx, g2.T(), g1.T(), "autonomia", origAut, "teste de fumaça da fase 6: volta ao data.config anterior")
		r2 := changeConfig(ctx, g2.T(), g1.T(), "mcp", origMCP, "teste de fumaça da fase 6: volta ao data.config anterior")
		step(r1 != "" && r2 != "", "políticas restauradas, worker e MED automático desligados: autonomia %s, mcp %s", r1, r2)
	}()

	mcpOn := cloneCfg(origMCP)
	clientes, _ := mcpOn["clientes"].(map[string]any)
	wc, _ := clientes[workerClient].(map[string]any)
	if wc == nil {
		step(false, "client %s ausente em mcp.ferramentas", workerClient)
		return
	}
	wc["habilitado"] = true
	// Os limites do teste são os da carga inicial (policies/med_autonomia.config.json, na
	// imagem), não o que estiver em vigor: uma execução interrompida pode ter deixado outros.
	autOn := cloneCfg(origAut)
	if raw, err := os.ReadFile("/policies/med_autonomia.config.json"); err == nil {
		_ = json.Unmarshal(raw, &autOn)
	}
	autOn["med_automatico_habilitado"] = true
	if lim, _ := autOn["limite_diario"].(float64); int64(lim) < getUsage(ctx, g1.T()).Used+10 {
		autOn["limite_diario"] = getUsage(ctx, g1.T()).Used + 10 // vagas para o teste de hoje
	}
	rMCP := changeConfig(ctx, g1.T(), g2.T(), "mcp", mcpOn, "teste de fumaça da fase 6: liga o worker autônomo")
	rAut := changeConfig(ctx, g1.T(), g2.T(), "autonomia", autOn, "teste de fumaça da fase 6: liga o MED automático")
	t1, t2 := waitMCPRevision(ctx, auto.T(), rMCP), waitMEDRevision(ctx, g1.T(), rAut)
	st := workerMCPStatus(ctx, auto.T())
	step(t1 >= 0 && t2 >= 0 && st.Enabled && getUsage(ctx, g1.T()).Enabled,
		"worker e MED automático ligados com quatro olhos (mcp %s em %.1f s, autonomia %s em %.1f s)", rMCP, t1.Seconds(), rAut, t2.Seconds())

	// 2. Conta laranja dentro dos limites: MED automático sem ação humana.
	before := getWorker(ctx, n2.T())
	done, cases := laranja(ctx, token, n2, 3, func(d caseDetail) bool {
		return d.Case.DecidedByAgent && d.Case.MEDStatus != nil && *d.Case.MEDStatus == "executed"
	})
	w := getWorker(ctx, n2.T())
	fmt.Printf("   worker: recebidos %d, investigados %d, MED executados %d, negados %d, ignorados %v\n",
		w.Received-before.Received, w.Investigated-before.Investigated, w.MEDExecuted-before.MEDExecuted, w.MEDDenied-before.MEDDenied, w.Skipped)
	step(done != nil, "conta laranja: caso decidido pelo agente com MED executado (%d casos na execução)", len(cases))
	if done != nil {
		c := done.Case
		step(c.Outcome != nil && *c.Outcome == "fraud" && c.Assignee == nil && deref(c.DecidedBy) == workerClient,
			"%s: fraude decidida por %s, sem responsável humano, protocolo %s, %s", c.CaseNumber, deref(c.DecidedBy), deref(c.MEDProtocol), brl(c.AmountCents))
		med := waitAudit(ctx, n2.T(), c.CaseID, 30*time.Second, func(r map[string]any) bool {
			d := payloadData(r)
			return r["event_type"] == "med.requested" && d["proposer"] == "agent" && d["status"] == "executed"
		})
		decided := waitAudit(ctx, n2.T(), c.CaseID, 30*time.Second, func(r map[string]any) bool {
			return r["event_type"] == "case.decided" && r["actor_type"] == "agent"
		})
		var humans []string
		for _, r := range auditRecords(ctx, n2.T(), c.CaseID) {
			if r["actor_type"] == "human" || r["actor_type"] == "agent_on_behalf_of_human" {
				humans = append(humans, fmt.Sprint(r["event_type"], "/", r["actor_id"]))
			}
		}
		aut, _ := payloadData(med)["autonomy"].(map[string]any)
		step(med != nil && decided != nil && len(humans) == 0,
			"auditoria: med.requested (agente, confiança composta %v, sinais %v) e case.decided do agente; nenhum ator humano %v",
			val(aut, "confianca_composta"), val(aut, "sinais"), humans)

		// 3. Evento duplicado: o mesmo case.opened de novo não gera outra investigação.
		opened := waitAudit(ctx, n2.T(), c.CaseID, 10*time.Second, func(r map[string]any) bool { return r["event_type"] == "case.opened" })
		prod, err := kafkax.NewProducer(config.List("KAFKA_BROKERS", []string{"kafka:9092"}))
		if err == nil && opened != nil {
			wb := getWorker(ctx, n2.T())
			env, _ := kafkax.NewEnvelope(ctx, "case.opened", "1.0", "casos", payloadData(opened))
			env.Actor = &kafkax.Actor{Type: "service", ID: "casos"}
			// Reentrega de verdade: mesmo event_id e trace_id do evento original (o smoke
			// não tem span, e trace_id vazio não passa no schema).
			if orig, ok := opened["payload"].(map[string]any); ok {
				if id, _ := orig["event_id"].(string); id != "" {
					env.EventID = id
				}
				if tid, _ := orig["trace_id"].(string); tid != "" {
					env.TraceID = tid
				}
			}
			perr := prod.Publish(ctx, "case.opened", c.CaseID, env)
			prod.Close()
			var wa workerStats
			for i := 0; i < 60; i++ { // o worker pode estar ocupado com outros casos da execução
				time.Sleep(time.Second)
				wa = getWorker(ctx, n2.T())
				if wa.Skipped["repetido"] > wb.Skipped["repetido"] {
					break
				}
			}
			outs := agentOutputsBy(ctx, n2.T(), c.CaseID, workerClient)
			step(perr == nil && wa.Skipped["repetido"] > wb.Skipped["repetido"] && outs == 1,
				"case.opened repetido: o worker recebeu e descartou pela reserva (repetidos %d -> %d); o caso tem %d dossiê do worker (publicar: %v)",
				wb.Skipped["repetido"], wa.Skipped["repetido"], outs, perr)
		} else {
			step(false, "republicar case.opened: %v (evento na auditoria: %v)", err, opened != nil)
		}
	}

	// 4. Acima do limite de valor do agente: fica na fila do analista, com o motivo.
	low := cloneCfg(autOn)
	low["limite_valor_centavos"] = map[string]any{"varejo": 1000, "alta_renda": 1000, "pj": 1000}
	rLow := changeConfig(ctx, g1.T(), g2.T(), "autonomia", low, "teste de fumaça da fase 6: limite do agente em R$ 10")
	waitMEDRevision(ctx, g1.T(), rLow)
	// Uma execução ao vivo; o modelo costuma bloquear a chave laranja depois de várias
	// execuções (REJECTED: não há o que recuperar). Sem caso ao vivo, o passo 6 confere o
	// limite de valor pela mesma ferramenta do worker (propose_med) num caso elegível.
	denied, _ := laranja(ctx, token, n2, 1, func(d caseDetail) bool {
		return d.Case.AgentMEDStatus != nil && *d.Case.AgentMEDStatus == "denied" &&
			slices.ContainsFunc(d.Case.AgentMEDReason, func(m string) bool { return strings.Contains(m, "valor acima do limite") })
	})
	if denied != nil {
		c := denied.Case
		step(c.Status != "decided" && !c.DecidedByAgent && c.MEDStatus == nil,
			"%s (%s) acima do limite: segue na fila (%s) com o motivo %q", c.CaseNumber, brl(c.AmountCents), c.Status, c.AgentMEDReason)
	} else {
		fmt.Println("   nenhuma fraude liquidada nesta execução ao vivo: o limite de valor é conferido no passo 6")
	}

	// 5. Kill switch do worker: casos novos não são investigados.
	st0, raw, _ := send(ctx, http.MethodPost, policyURL+"/policy/mcp/kill-switch", g1.T(),
		map[string]any{"switch": "worker", "justification": "teste de fumaça da fase 6: para o worker"}, nil)
	var ks struct {
		Revision string `json:"revision"`
	}
	_ = json.Unmarshal(raw, &ks)
	took := waitMCPRevision(ctx, auto.T(), ks.Revision)
	step(st0 == http.StatusOK && took >= 0 && !workerMCPStatus(ctx, auto.T()).Enabled,
		"kill switch do worker por um gestor, sem quatro olhos: mcp-casos desliga em %.1f s (%d)", took.Seconds(), st0)
	time.Sleep(6 * time.Second) // cache de 5 s do status no worker
	wb := getWorker(ctx, n2.T())
	start := time.Now().UTC()
	runID := startRun(ctx, token.T(), map[string]any{"mode": "scenarios", "tps": 4, "scenario_ids": []string{"conta-laranja"},
		"instances_per_scenario": 1, "seed": time.Now().Unix()%1000 + 2, "step_up_mode": "auto"})
	waitRun(ctx, token.T(), runID)
	time.Sleep(15 * time.Second)
	wa := getWorker(ctx, n2.T())
	offCases := runCases(ctx, n2.T(), runID, start, map[string]caseDetail{})
	investigated := 0
	for id := range offCases {
		investigated += agentOutputsBy(ctx, n2.T(), id, workerClient)
	}
	// "desligado" vem do status em cache; "negado" é a política recusando a reserva (cache velho).
	offSkips := wa.Skipped["desligado"] + wa.Skipped["negado"] - wb.Skipped["desligado"] - wb.Skipped["negado"]
	step(runID != "" && len(offCases) > 0 && investigated == 0 && offSkips > 0,
		"worker desligado: %d casos novos, nenhum investigado (descartados pelo kill switch: %d)",
		len(offCases), offSkips)

	// 6. Limite diário: 21 propostas ao mesmo tempo, 20 vagas.
	relaxed := cloneCfg(autOn)
	relaxed["limite_valor_centavos"] = map[string]any{"varejo": 100_000_000, "alta_renda": 100_000_000, "pj": 100_000_000}
	relaxed["confianca_minima"], relaxed["confianca_agente_minima"] = 0.1, 0.1
	relaxed["evidencias_minimas"], relaxed["citacoes_minimas"] = 0, 0
	// Casos elegíveis com o worker ainda desligado (o tráfego extra não vira investigação nem
	// gasta vaga); depois o client volta a ser habilitado, sem tráfego novo, para o smoke propor.
	need := 22
	if denied == nil {
		need = 23
	}
	elig := eligibleCases(ctx, token.T(), n2.T(), need)
	step(len(elig) >= need, "%d casos abertos, liquidados e sem decisão para o teste do limite diário", len(elig))
	_, mcpNow := getBundle(ctx, g1.T(), "mcp")
	mcpBack := cloneCfg(mcpNow.Active.Config)
	if cl, ok := mcpBack["clientes"].(map[string]any)[workerClient].(map[string]any); ok {
		cl["habilitado"] = true
	}
	rBack := changeConfig(ctx, g1.T(), g2.T(), "mcp", mcpBack, "teste de fumaça da fase 6: client do agente para o teste do limite diário")
	waitMCPRevision(ctx, auto.T(), rBack)
	used := getUsage(ctx, g1.T()).Used
	relaxed["limite_diario"] = used + 20
	rRel := changeConfig(ctx, g1.T(), g2.T(), "autonomia", relaxed, "teste de fumaça da fase 6: 20 vagas no limite diário")
	waitMEDRevision(ctx, g1.T(), rRel)
	if len(elig) >= need {
		outs := make([]string, len(elig))
		for i, id := range elig {
			o, e := mcpCall(ctx, mcpCasosURL, auto.T(), id, "attach_agent_output", map[string]any{
				"kind": "dossier", "status": "complete", "tool_calls": []any{}, "citations_total": 2, "citations_invalid": 0,
				"recommendation": "provavel_fraude", "confidence": 0.95, "model": "smoke",
				"content": map[string]any{"resumo": "Dossiê sintético do teste do limite diário.", "recomendacao": "provavel_fraude",
					"confianca": 0.95, "tipologia_provavel": "conta_laranja", "achados": []any{}, "politicas": []any{},
					"lacunas": []any{}, "proximos_passos": []any{}},
			})
			if e != "" {
				step(false, "anexar dossiê sintético em %s: %s", id, e)
				return
			}
			outs[i], _ = o["output_id"].(string)
		}
		results := make([]map[string]any, 21)
		var wg sync.WaitGroup
		for i := 0; i < 21; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				r, e := mcpCall(ctx, mcpMedURL, auto.T(), elig[i], "propose_med", map[string]any{
					"output_id": outs[i], "justificativa": "teste de fumaça: limite diário de MEDs automáticos"})
				if e != "" {
					r = map[string]any{"status": "erro", "erro": e}
				}
				results[i] = r
			}(i)
		}
		wg.Wait()
		count := map[string]int{}
		var limitDeny int
		for _, r := range results {
			count[fmt.Sprint(r["status"])]++
			if ms, ok := r["motivos"].([]any); ok && slices.ContainsFunc(ms, func(m any) bool { return strings.Contains(fmt.Sprint(m), "limite diário") }) {
				limitDeny++
			}
		}
		u := getUsage(ctx, g1.T())
		step(count["executed"] == 20 && count["denied"] == 1 && limitDeny == 1 && u.Used == used+20,
			"21 propostas simultâneas, 20 vagas: %d executados, %d negado pelo limite diário (uso %d/%v) %v", count["executed"], limitDeny, u.Used, u.Limit, count)

		// O mcp-med também audita a chamada (agent.action com tool.server = mcp-med).
		medAction := waitAudit(ctx, n2.T(), elig[0], 20*time.Second, func(r map[string]any) bool {
			tool, _ := payloadData(r)["tool"].(map[string]any)
			return r["event_type"] == "agent.action" && tool["server"] == "mcp-med"
		})
		step(medAction != nil, "auditoria: agent.action do mcp-med (propose_med) na trilha do caso")

		// 4 (sem caso ao vivo). Limite de valor de R$ 10 pela mesma ferramenta do worker.
		if denied == nil {
			lowRel := cloneCfg(relaxed)
			lowRel["limite_valor_centavos"] = map[string]any{"varejo": 1000, "alta_renda": 1000, "pj": 1000}
			lowRel["limite_diario"] = min(used+40, 1000)
			rLR := changeConfig(ctx, g1.T(), g2.T(), "autonomia", lowRel, "teste de fumaça da fase 6: limite do agente em R$ 10")
			waitMEDRevision(ctx, g1.T(), rLR)
			r, e := mcpCall(ctx, mcpMedURL, auto.T(), elig[22], "propose_med", map[string]any{
				"output_id": outs[22], "justificativa": "teste de fumaça: caso acima do limite de valor"})
			d := getDetail(ctx, n2.T(), elig[22])
			motivos := fmt.Sprint(r["motivos"])
			step(e == "" && r["status"] == "denied" && strings.Contains(motivos, "valor acima do limite") &&
				d.Case.Status != "decided" && !d.Case.DecidedByAgent && d.Case.MEDStatus == nil,
				"%s (%s) acima do limite: segue na fila (%s) com o motivo %s %s", d.Case.CaseNumber, brl(d.Case.AmountCents), d.Case.Status, motivos, e)
		}

		// 7. Kill switch do MED automático: nega em segundos.
		more := cloneCfg(relaxed)
		more["limite_diario"] = min(used+40, 1000)
		rMore := changeConfig(ctx, g1.T(), g2.T(), "autonomia", more, "teste de fumaça da fase 6: vagas para o teste do kill switch")
		waitMEDRevision(ctx, g1.T(), rMore)
		t0 := time.Now()
		st1, raw, _ := send(ctx, http.MethodPost, policyURL+"/policy/autonomia/kill-switch", g2.T(),
			map[string]any{"switch": "med_automatico", "justification": "teste de fumaça da fase 6: para o MED automático"}, nil)
		_ = json.Unmarshal(raw, &ks)
		took := waitMEDRevision(ctx, g1.T(), ks.Revision)
		r, e := mcpCall(ctx, mcpMedURL, auto.T(), elig[21], "propose_med", map[string]any{
			"output_id": outs[21], "justificativa": "teste de fumaça: proposta depois do kill switch"})
		motivos := fmt.Sprint(r["motivos"])
		step(st1 == http.StatusOK && took >= 0 && e == "" && r["status"] == "denied" && strings.Contains(motivos, "kill switch"),
			"kill switch do MED automático: a execução do MED usa a revisão nova em %.1f s e nega a proposta seguinte (%s) %s",
			time.Since(t0).Seconds(), motivos, e)
	}
}

// tokenSrc guarda um token e pede outro quando passa de 2,5 min (os tokens do realm duram 5).
type tokenSrc struct {
	mu  sync.Mutex
	get func() (string, error)
	tok string
	at  time.Time
}

func (t *tokenSrc) Init() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	v, err := t.get()
	if err == nil {
		t.tok, t.at = v, time.Now()
	}
	return err
}

func (t *tokenSrc) T() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if time.Since(t.at) > 150*time.Second {
		if v, err := t.get(); err == nil {
			t.tok, t.at = v, time.Now()
		}
	}
	return t.tok
}

// laranja roda o cenário conta laranja até achar um caso que satisfaz match (até 3 execuções).
// Só transferência liquidada tem MED: quando o motor já pede step-up para a chave laranja e o
// pagador nega, a transferência é rejeitada e o worker não propõe nada. Por isso pode precisar
// de mais de uma execução (outra chave laranja, sem histórico).
func laranja(ctx context.Context, token, analyst *tokenSrc, attempts int, match func(caseDetail) bool) (*caseDetail, map[string]caseDetail) {
	var cases map[string]caseDetail
	for attempt := 1; attempt <= attempts && ctx.Err() == nil; attempt++ {
		start := time.Now().UTC()
		runID := startRun(ctx, token.T(), map[string]any{"mode": "scenarios", "tps": 3, "scenario_ids": []string{"conta-laranja"},
			"instances_per_scenario": 3, "seed": time.Now().UnixNano() % 1_000_000, "step_up_mode": "auto"})
		fmt.Printf("   execução %d do cenário conta laranja: %s\n", attempt, runID)
		if runID == "" {
			continue
		}
		seen := map[string]caseDetail{}
		deadline := time.Now().Add(150 * time.Second)
		for time.Now().Before(deadline) && ctx.Err() == nil {
			time.Sleep(5 * time.Second)
			cases = runCases(ctx, analyst.T(), runID, start, seen)
			for id, d := range cases {
				if match(d) {
					dd := d
					return &dd, cases
				}
				if d.Case.Status != "decided" { // relê os abertos na próxima volta
					delete(seen, id)
				}
			}
		}
		final := map[string]int{}
		for _, d := range cases {
			final[d.Case.FinalStatus+"/"+deref(d.Case.AgentMEDStatus)]++
		}
		fmt.Printf("   %d casos, situação/MED do agente: %v\n", len(cases), final)
	}
	return nil, cases
}

// agentOutputsBy conta os dossiês do client no caso.
func agentOutputsBy(ctx context.Context, token, caseID, client string) int {
	_, raw, _ := send(ctx, http.MethodGet, casesURL+"/cases/"+caseID+"/agent", token, nil, nil)
	var out struct {
		Outputs []struct {
			Kind        string `json:"kind"`
			ActorClient string `json:"actor_client"`
		} `json:"outputs"`
	}
	_ = json.Unmarshal(raw, &out)
	n := 0
	for _, o := range out.Outputs {
		if o.Kind == "dossier" && o.ActorClient == client {
			n++
		}
	}
	return n
}

// fase6Start marca o início do smoke: o SPI simulado guarda as liquidações só em memória, e
// um caso de antes de um make up (SPI recriado) tem MED recusado com 404 pelo SPI.
var fase6Start time.Time

// eligibleCases acha n casos abertos desde o início do smoke, liquidados e sem MED. Gera
// tráfego com fraude se faltarem.
func eligibleCases(ctx context.Context, smokeToken, analyst string, n int) []string {
	var out []string
	started := ""
	// A execução extra termina antes de o client voltar: o case.opened dela não pode virar
	// investigação nem gastar vaga do limite diário.
	defer func() {
		if started != "" {
			waitRun(ctx, smokeToken, started)
			time.Sleep(10 * time.Second)
		}
	}()
	deadline := time.Now().Add(3 * time.Minute)
	for time.Now().Before(deadline) && ctx.Err() == nil {
		out = out[:0]
		// view=all vem dos mais novos para os mais velhos; para no primeiro caso de antes do
		// início do smoke.
		older := false
		for off := 0; off < 2000 && len(out) < n && !older; off += 200 {
			_, raw, _ := send(ctx, http.MethodGet, fmt.Sprintf("%s/cases?view=all&limit=200&offset=%d", casesURL, off), analyst, nil, nil)
			var list struct {
				Items []struct {
					CaseID         string    `json:"case_id"`
					TransferID     string    `json:"transfer_id"`
					Status         string    `json:"status"`
					FinalStatus    string    `json:"final_status"`
					MEDStatus      *string   `json:"med_status"`
					AgentMEDStatus *string   `json:"agent_med_status"`
					OpenedAt       time.Time `json:"opened_at"`
				} `json:"items"`
			}
			_ = json.Unmarshal(raw, &list)
			for _, it := range list.Items {
				if it.OpenedAt.Before(fase6Start) {
					older = true
					break
				}
				if it.Status != "open" || it.FinalStatus != "COMPLETED" || it.MEDStatus != nil || it.AgentMEDStatus != nil {
					continue
				}
				if settled(ctx, smokeToken, it.TransferID) {
					out = append(out, it.CaseID)
					if len(out) == n {
						return out
					}
				}
			}
			if len(list.Items) < 200 {
				break
			}
		}
		if started == "" {
			started = startRun(ctx, smokeToken, map[string]any{"mode": "continuous", "tps": 100, "total_transfers": 400,
				"seed": time.Now().Unix() % 1000, "fraud_ratio": 0.4, "step_up_mode": "auto"})
			fmt.Printf("   poucos casos elegíveis (%d): execução do simulador %s para abrir mais\n", len(out), started)
		}
		time.Sleep(5 * time.Second)
	}
	return out
}

func brl(cents int64) string { return fmt.Sprintf("R$ %.2f", float64(cents)/100) }
