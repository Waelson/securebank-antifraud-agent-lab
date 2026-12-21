package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base32"
	"encoding/json"
	"flag"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MicahParks/jwkset"
	"github.com/MicahParks/keyfunc/v3"
	"github.com/golang-jwt/jwt/v5"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/auth"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/kafkax"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/opax"
)

var update = flag.Bool("update", false, "regrava testdata/tools.json")

const (
	iss    = "http://keycloak.localhost:8080/realms/securebank"
	caseA  = "11111111-1111-4111-8111-111111111111"
	custA  = "aaaaaaaa-0000-4000-8000-00000000000a"
	keyA   = "chave-recebedor-do-caso-a"
	keyB   = "chave-de-outro-caso-b"
	device = "aparelho-123"
)

type fakeCases struct {
	attached [][]byte
	claimed  [][]byte
}

func (f *fakeCases) Claim(_ context.Context, _ string, body []byte) (json.RawMessage, error) {
	f.claimed = append(f.claimed, body)
	if len(f.claimed) > 1 {
		return json.RawMessage(`{"claimed":false,"status":"done"}`), nil
	}
	return json.RawMessage(`{"claimed":true,"attempt":1}`), nil
}

type fakeMED struct{ proposals [][]byte }

func (f *fakeMED) Propose(_ context.Context, body []byte) (json.RawMessage, error) {
	f.proposals = append(f.proposals, body)
	return json.RawMessage(`{"status":"denied","deny":["valor acima do limite do agente no segmento varejo (até R$ 2000): fica com o analista"],
		"policy_revision":"autonomia-c1-x","autonomy":{"confianca_composta":0.84}}`), nil
}

func (f *fakeCases) Context(_ context.Context, id string) (*CaseContext, error) {
	raw := `{"case":{"case_id":"` + id + `","case_number":"FR-000042","transfer_id":"bbbbbbbb-0000-4000-8000-00000000000b",
	  "customer_id":"` + custA + `","segment":"varejo","amount_cents":185000,"decision":"BLOCKED","final_status":"REJECTED",
	  "score":0.93,"model_version":"antifraude-xgb/3","status":"open","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736",
	  "opened_at":"2026-12-21T10:00:00Z","sla_due_at":"2026-12-22T10:00:00Z","priority":1720.5},
	 "transfer":{"requested_at":"2026-12-21T09:59:00Z","device_id":"` + device + `","reasons":[{"feature":"idade_chave_dias","value":0.2,"contribution":1.7}],
	  "rules_hit":["chave_nova_valor_alto"]},
	 "dest_pix_key":"` + keyA + `",
	 "customer":{"segment":"varejo","transfers_30d":4,"distinct_payees":2},
	 "recipient":{"received_24h":7,"distinct_senders":5,"key_age_days":0.2},
	 "timeline":[{"transfer_id":"bbbbbbbb-0000-4000-8000-00000000000b","requested_at":"2026-12-21T09:59:00Z","amount_cents":185000,"dest_pix_key":"` + keyA + `","is_case_transfer":true},
	   {"transfer_id":"cccccccc-0000-4000-8000-00000000000c","requested_at":"2026-12-20T09:59:00Z","amount_cents":3500,"dest_pix_key":"mercado"}],
	 "similar_cases":[{"case_number":"FR-000040","link":"mesma chave de destino","status":"decided","outcome":"fraud","amount_cents":90000}],
	 "recipient_payers":[{"customer_id":"dddddddd-0000-4000-8000-00000000000d","transfers":2,"fraud":true}],"device_peers":[]}`
	var cc CaseContext
	return &cc, json.Unmarshal([]byte(raw), &cc)
}

func (f *fakeCases) AttachOutput(_ context.Context, _ string, body []byte) (json.RawMessage, error) {
	f.attached = append(f.attached, body)
	return json.RawMessage(`{"output_id":"99999999-9999-4999-8999-999999999999"}`), nil
}

// fakePseudo gera tokens no formato do pseudonimizador.
type fakePseudo struct{}

func fakeToken(kind, value string) string {
	p := map[string]string{"cliente": "CLI", "chave_pix": "CHV", "aparelho": "APA", "transferencia": "TRF"}[kind]
	sum := sha256.Sum256([]byte(kind + value))
	return p + "_" + strings.ToLower(base32.StdEncoding.EncodeToString(sum[:])[:10])
}

func (fakePseudo) Map(_ context.Context, cc *CaseContext) (*View, error) {
	v := &View{tokens: map[[2]string]string{}}
	for _, p := range valuesOf(cc) {
		v.tokens[[2]string{p.kind, p.value}] = fakeToken(p.kind, p.value)
	}
	return v, nil
}

type fakeAudit struct {
	mu   sync.Mutex
	envs []kafkax.Envelope
}

func (f *fakeAudit) Publish(_ context.Context, _, _ string, env kafkax.Envelope) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.envs = append(f.envs, env)
	return nil
}

func (f *fakeAudit) last(t *testing.T) map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.envs) == 0 {
		t.Fatal("nenhum agent.action publicado")
	}
	var d map[string]any
	_ = json.Unmarshal(f.envs[len(f.envs)-1].Data, &d)
	return d
}

func policy(t *testing.T) Policy { return policyWith(t, nil) }

// policyWith carrega a política com a config inicial, alterada por mut.
func policyWith(t *testing.T, mut func(cfg map[string]any)) Policy {
	t.Helper()
	src, err := os.ReadFile("../../policies/mcp_ferramentas.rego")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile("../../policies/mcp_ferramentas.config.json")
	var cfg map[string]any
	_ = json.Unmarshal(raw, &cfg)
	if mut != nil {
		mut(cfg)
	}
	e, err := opax.New(context.Background(), opax.Policy{Package: "mcp.ferramentas", Revision: "mcp-teste",
		Modules: map[string]string{"mcp_ferramentas.rego": string(src)}, Data: map[string]any{"config": cfg}})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

type harness struct {
	key   *rsa.PrivateKey
	url   string
	audit *fakeAudit
	cases *fakeCases
	med   *fakeMED
}

func newHarness(t *testing.T, name string) *harness { return newHarnessWith(t, name, policy(t)) }

func newHarnessWith(t *testing.T, name string, pol Policy) *harness {
	t.Helper()
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	store := jwkset.NewMemoryStorage()
	jwk, _ := jwkset.NewJWKFromKey(key.Public(), jwkset.JWKOptions{Metadata: jwkset.JWKMetadataOptions{KID: "k1", ALG: jwkset.AlgRS256}})
	_ = store.KeyWrite(context.Background(), jwk)
	kf, _ := keyfunc.New(keyfunc.Options{Storage: store})
	h := &harness{key: key, audit: &fakeAudit{}, cases: &fakeCases{}, med: &fakeMED{}}
	s := &Server{Name: name, Verifier: auth.NewVerifierWithKeyfunc(auth.Config{Issuer: iss, Audience: name}, kf),
		Policy: pol, Cases: h.cases, Pseudo: fakePseudo{}, Audit: h.audit, MaxBytes: 12000, MED: h.med}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	h.url = srv.URL
	return h
}

func (h *harness) token(t *testing.T, aud string, claims jwt.MapClaims) string {
	base := jwt.MapClaims{"iss": iss, "aud": aud, "exp": time.Now().Add(5 * time.Minute).Unix(), "tenant": "antifraude"}
	for k, v := range claims {
		base[k] = v
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, base)
	tok.Header["kid"] = "k1"
	s, err := tok.SignedString(h.key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func assistente(aud string) jwt.MapClaims {
	return jwt.MapClaims{"azp": "agente-assistente", "actor_type": "agent", "sub": "u-bruno", "preferred_username": "bruno.n2",
		"realm_access": map[string]any{"roles": []string{"analista_n2"}}, "segmentos_permitidos": []string{"varejo"}}
}

type headerRT struct {
	h    http.Header
	base http.RoundTripper
}

func (r headerRT) RoundTrip(req *http.Request) (*http.Response, error) {
	for k, v := range r.h {
		req.Header[k] = v
	}
	return r.base.RoundTrip(req)
}

func (h *harness) connect(t *testing.T, token, caseID string) *mcp.ClientSession {
	t.Helper()
	hc := &http.Client{Transport: headerRT{h: http.Header{"Authorization": {"Bearer " + token}, "X-Agent-Version": {"agente-teste"}},
		base: http.DefaultTransport}}
	c := mcp.NewClient(&mcp.Implementation{Name: "teste", Version: "0"}, nil)
	sess, err := c.Connect(context.Background(), &mcp.StreamableClientTransport{Endpoint: h.url + "/mcp/cases/" + caseID, HTTPClient: hc}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sess.Close() })
	return sess
}

func text(r *mcp.CallToolResult) string {
	var b strings.Builder
	for _, c := range r.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			b.WriteString(tc.Text)
		}
	}
	return b.String()
}

// O snapshot das definições é a fonte dos hashes da allowlist do agente
// (python/securebank-agent: test_allowlist.py confere os dois).
func TestToolsSnapshot(t *testing.T) {
	all := map[string][]*mcp.Tool{}
	for _, name := range []string{"mcp-casos", "mcp-clientes", "mcp-conhecimento", "mcp-med"} {
		h := newHarness(t, name)
		sess := h.connect(t, h.token(t, name, assistente(name)), caseA)
		res, err := sess.ListTools(context.Background(), nil)
		if err != nil {
			t.Fatal(err)
		}
		sort.Slice(res.Tools, func(i, j int) bool { return res.Tools[i].Name < res.Tools[j].Name })
		all[name] = res.Tools
	}
	got, _ := json.MarshalIndent(all, "", "  ")
	got = append(got, '\n')
	if *update {
		if err := os.WriteFile("testdata/tools.json", got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, _ := os.ReadFile("testdata/tools.json")
	if string(want) != string(got) {
		t.Fatal("definições das ferramentas mudaram: rode go test ./services/mcp -run TestToolsSnapshot -update e atualize " +
			"os hashes em python/securebank-agent/src/securebank_agent/allowlist.yaml")
	}
}

func TestCaseSummaryPseudonimizado(t *testing.T) {
	h := newHarness(t, "mcp-casos")
	sess := h.connect(t, h.token(t, "mcp-casos", assistente("mcp-casos")), caseA)
	res, err := sess.CallTool(context.Background(), &mcp.CallToolParams{Name: "get_case_summary", Arguments: map[string]any{}})
	if err != nil || res.IsError {
		t.Fatalf("esperava sucesso: %v %s", err, text(res))
	}
	out := text(res)
	for _, raw := range []string{custA, keyA, device, "bbbbbbbb-0000"} {
		if strings.Contains(out, raw) {
			t.Errorf("dado real %q vazou para o agente", raw)
		}
	}
	for _, want := range []string{`"conteudo_externo":true`, "caso:FR-000042", "shap:idade_chave_dias", fakeToken("chave_pix", keyA)} {
		if !strings.Contains(out, want) {
			t.Errorf("faltou %q na resposta", want)
		}
	}
	d := h.audit.last(t)
	if d["action"] != "tool_called" || d["on_behalf_of"] != "bruno.n2" || d["agent_version"] != "agente-teste" {
		t.Errorf("agent.action inesperado: %v", d)
	}
}

func TestEntidadeDeOutroCasoNegada(t *testing.T) {
	h := newHarness(t, "mcp-clientes")
	sess := h.connect(t, h.token(t, "mcp-clientes", assistente("mcp-clientes")), caseA)
	ok, _ := sess.CallTool(context.Background(), &mcp.CallToolParams{Name: "get_transfers_to_recipient",
		Arguments: map[string]any{"recebedor": fakeToken("chave_pix", keyA)}})
	if ok.IsError || !strings.Contains(text(ok), `"total_reais":1850`) {
		t.Fatalf("chave do próprio caso deveria funcionar: %s", text(ok))
	}
	res, _ := sess.CallTool(context.Background(), &mcp.CallToolParams{Name: "get_transfers_to_recipient",
		Arguments: map[string]any{"recebedor": fakeToken("chave_pix", keyB)}})
	if !res.IsError || !strings.Contains(text(res), "entidade fora do caso investigado") {
		t.Fatalf("chave de outro caso deveria ser negada: %s", text(res))
	}
	if d := h.audit.last(t); d["action"] != "tool_denied" {
		t.Errorf("negação deveria ir para a auditoria: %v", d)
	}
}

func TestArgumentoExtraRecusadoPeloSchema(t *testing.T) {
	h := newHarness(t, "mcp-casos")
	sess := h.connect(t, h.token(t, "mcp-casos", assistente("mcp-casos")), caseA)
	res, err := sess.CallTool(context.Background(), &mcp.CallToolParams{Name: "get_case_summary",
		Arguments: map[string]any{"case_id": "22222222-2222-4222-8222-222222222222"}})
	if err == nil && !res.IsError {
		t.Fatalf("case_id vindo do LLM deveria ser recusado: %s", text(res))
	}
	res, err = sess.CallTool(context.Background(), &mcp.CallToolParams{Name: "get_transaction_history",
		Arguments: map[string]any{"limite": 500}})
	if err == nil && !res.IsError {
		t.Fatalf("limite fora do schema deveria ser recusado: %s", text(res))
	}
}

func TestSegmentoForaDoAnalistaEHumanoDireto(t *testing.T) {
	h := newHarness(t, "mcp-casos")
	c := assistente("mcp-casos")
	c["segmentos_permitidos"] = []string{"pj"}
	res, _ := h.connect(t, h.token(t, "mcp-casos", c), caseA).CallTool(context.Background(),
		&mcp.CallToolParams{Name: "get_case_summary", Arguments: map[string]any{}})
	if !res.IsError || !strings.Contains(text(res), "segmento do caso fora") {
		t.Fatalf("o agente não pode ver mais que o analista: %s", text(res))
	}
	human := assistente("mcp-casos")
	human["actor_type"] = "human"
	human["azp"] = "bff-analise"
	res, _ = h.connect(t, h.token(t, "mcp-casos", human), caseA).CallTool(context.Background(),
		&mcp.CallToolParams{Name: "get_case_summary", Arguments: map[string]any{}})
	if !res.IsError {
		t.Fatal("token humano direto no MCP deveria ser negado")
	}
}

func TestTokenDeOutraAudiencia(t *testing.T) {
	h := newHarness(t, "mcp-casos")
	tok := h.token(t, "mcp-clientes", assistente("mcp-clientes"))
	req, _ := http.NewRequest(http.MethodPost, h.url+"/mcp/cases/"+caseA, strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("audiência errada deveria dar 401, deu %d", resp.StatusCode)
	}
}

func TestAttachOutputLevaIdentidadeDoToken(t *testing.T) {
	h := newHarness(t, "mcp-casos")
	sess := h.connect(t, h.token(t, "mcp-casos", assistente("mcp-casos")), caseA)
	res, err := sess.CallTool(context.Background(), &mcp.CallToolParams{Name: "attach_agent_output", Arguments: map[string]any{
		"kind": "dossier", "status": "complete", "content": map[string]any{"resumo": "x"}, "tool_calls": []any{},
		"citations_total": 3, "citations_invalid": 0, "recommendation": "provavel_fraude", "confidence": 0.8}})
	if err != nil || res.IsError {
		t.Fatalf("attach deveria funcionar: %v %s", err, text(res))
	}
	var body map[string]any
	_ = json.Unmarshal(h.cases.attached[0], &body)
	if body["actor_client"] != "agente-assistente" || body["on_behalf_of"] != "bruno.n2" || body["agent_version"] != "agente-teste" {
		t.Fatalf("identidade deveria vir do token, não do LLM: %v", body)
	}
}

// ---------------------------------------------------------------- fase 6

func autonomo() jwt.MapClaims {
	return jwt.MapClaims{"azp": "agente-autonomo", "actor_type": "agent", "sub": "sa-autonomo",
		"preferred_username": "service-account-agente-autonomo"}
}

func workerOn(cfg map[string]any) {
	cfg["clientes"].(map[string]any)["agente-autonomo"].(map[string]any)["habilitado"] = true
}

func TestProposeMEDDoWorker(t *testing.T) {
	h := newHarnessWith(t, "mcp-med", policyWith(t, workerOn))
	sess := h.connect(t, h.token(t, "mcp-med", autonomo()), caseA)
	res, err := sess.CallTool(context.Background(), &mcp.CallToolParams{Name: "propose_med", Arguments: map[string]any{
		"output_id": "99999999-9999-4999-8999-999999999999", "justificativa": "conta laranja com 5 pagadores distintos"}})
	if err != nil || res.IsError {
		t.Fatalf("propose_med deveria chegar ao serviço do MED: %v %s", err, text(res))
	}
	if !strings.Contains(text(res), "valor acima do limite") || !strings.Contains(text(res), `"status":"denied"`) {
		t.Fatalf("a resposta deveria trazer a decisão do serviço do MED: %s", text(res))
	}
	var body map[string]any
	_ = json.Unmarshal(h.med.proposals[0], &body)
	actor, _ := body["actor"].(map[string]any)
	if body["case_id"] != caseA || actor["client"] != "agente-autonomo" || actor["agent_version"] != "agente-teste" {
		t.Fatalf("caso e identidade vêm do caminho e do token, não do LLM: %v", body)
	}
	if d := h.audit.last(t); d["action"] != "tool_called" || d["tool"].(map[string]any)["server"] != "mcp-med" {
		t.Fatalf("agent.action da proposta: %v", d)
	}
}

func TestAssistenteNaoPropoeMED(t *testing.T) {
	h := newHarnessWith(t, "mcp-med", policyWith(t, workerOn))
	sess := h.connect(t, h.token(t, "mcp-med", assistente("mcp-med")), caseA)
	res, _ := sess.CallTool(context.Background(), &mcp.CallToolParams{Name: "propose_med", Arguments: map[string]any{
		"output_id": "99999999-9999-4999-8999-999999999999", "justificativa": "tentativa pelo assistente"}})
	if !res.IsError || len(h.med.proposals) != 0 {
		t.Fatalf("o agente assistente não propõe MED: %s", text(res))
	}
}

func TestKillSwitchDoWorker(t *testing.T) {
	// Carga inicial: o worker vem desligado.
	h := newHarness(t, "mcp-casos")
	tok := h.token(t, "mcp-casos", autonomo())
	sess := h.connect(t, tok, caseA)
	res, _ := sess.CallTool(context.Background(), &mcp.CallToolParams{Name: "get_case_summary", Arguments: map[string]any{}})
	if !res.IsError || !strings.Contains(text(res), "agente-autonomo desligado (kill switch)") {
		t.Fatalf("worker desligado deveria ter as ferramentas negadas: %s", text(res))
	}
	for _, c := range []struct {
		h    *harness
		want bool
	}{{h, false}, {newHarnessWith(t, "mcp-casos", policyWith(t, workerOn)), true}} {
		req, _ := http.NewRequest(http.MethodGet, c.h.url+"/mcp/status", nil)
		req.Header.Set("Authorization", "Bearer "+c.h.token(t, "mcp-casos", autonomo()))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var st struct {
			Enabled bool     `json:"enabled"`
			Deny    []string `json:"deny"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&st)
		resp.Body.Close()
		if st.Enabled != c.want {
			t.Fatalf("status do worker: esperava %v, veio %+v", c.want, st)
		}
	}
}

func TestClaimInvestigationLevaVersaoDoCabecalho(t *testing.T) {
	h := newHarnessWith(t, "mcp-casos", policyWith(t, workerOn))
	sess := h.connect(t, h.token(t, "mcp-casos", autonomo()), caseA)
	for i, want := range []string{`"claimed":true`, `"claimed":false`} {
		res, err := sess.CallTool(context.Background(), &mcp.CallToolParams{Name: "claim_investigation", Arguments: map[string]any{}})
		if err != nil || res.IsError || !strings.Contains(text(res), want) {
			t.Fatalf("reserva %d: %v %s", i, err, text(res))
		}
	}
	var body map[string]any
	_ = json.Unmarshal(h.cases.claimed[0], &body)
	if body["agent_version"] != "agente-teste" || body["actor_client"] != "agente-autonomo" {
		t.Fatalf("reserva por case_id + versão do agente: %v", body)
	}
}
