package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/config"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/vaultx"
)

// Fase 3: análise de fraude. Critério de pronto:
//
//  1. casos abertos a partir das decisões do motor (simulador -> core -> antifraude -> casos);
//  2. o analista N1 tenta o MED e a política nega, com o motivo registrado no caso e na auditoria;
//  3. o analista N2 assume o caso e pede o MED de ponta a ponta: protocolo no caso e na auditoria;
//  4. a auditoria reconstrói a decisão (transação, score, versão do modelo, quem decidiu,
//     versão da política);
//  5. uma alteração de data.config com quatro olhos chega à API de casos em segundos, sem
//     reiniciar (e é desfeita no fim).
//
// Os usuários lab.n1, lab.n2, lab.gestor1 e lab.gestor2 já têm TOTP cadastrado; senha e
// segredo ficam no Vault (secret/lab-smoke/analista). O token vem do client lab-analista
// (login pelo formulário, com o código TOTP), com os mesmos claims do BFF da análise.

var (
	casesURL  = config.String("CASES_URL", "http://casos:8080")
	policyURL = config.String("POLICY_URL", "http://politicas:8080")
)

type labUsers struct {
	clientID, secret, password, totpSecret string
	lastStep                               map[string]int64
}

func labAnalystSecret(ctx context.Context) *labUsers {
	vc, err := vaultx.Login(ctx, vaultx.Config{Addr: config.String("VAULT_ADDR", "http://vault:8200"),
		AppRoleDir: config.String("VAULT_APPROLE_DIR", "/vault/approle")})
	must(err)
	s, err := vc.KV(ctx, "lab-smoke/analista")
	must(err)
	return &labUsers{clientID: s["client_id"], secret: s["client_secret"], password: s["password"], totpSecret: s["totp_secret"],
		lastStep: map[string]int64{}}
}

// totp calcula o código (RFC 6238, HMAC-SHA1, 6 dígitos, 30 s). O Keycloak usa os bytes do
// texto do segredo como chave.
func totp(secret string, t time.Time) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(t.Unix()/30))
	m := hmac.New(sha1.New, []byte(secret))
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	code := (binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff) % 1_000_000
	return fmt.Sprintf("%06d", code)
}

// login entra pelo formulário do Keycloak, como um navegador: Authorization Code + PKCE,
// usuário e senha, depois o código TOTP. Assim o token tem o auth_time do login, como o do
// BFF (o password grant não registra auth_time). O Keycloak não aceita o mesmo código duas
// vezes para o mesmo usuário: se já foi usado nesta janela, espera a próxima.
func (u *labUsers) login(ctx context.Context, user string) (string, error) {
	tok, err := u.loginOnce(ctx, user)
	if errors.Is(err, errNoCode) {
		// O Keycloak recusa o mesmo código TOTP duas vezes. Outro processo do smoke (por
		// exemplo o rag-seed logo antes do check-fase4) pode ter usado o código desta
		// janela de 30 s: tenta de novo na próxima.
		u.lastStep[user] = time.Now().Unix() / 30
		return u.loginOnce(ctx, user)
	}
	return tok, err
}

var errNoCode = errors.New("login sem código de autorização")

func (u *labUsers) loginOnce(ctx context.Context, user string) (string, error) {
	jar, _ := cookiejar.New(nil)
	const redirect = "http://smoke.localhost/callback"
	bc := &http.Client{Timeout: 15 * time.Second, Jar: jar, CheckRedirect: func(r *http.Request, _ []*http.Request) error {
		if strings.HasPrefix(r.URL.String(), redirect) {
			return http.ErrUseLastResponse
		}
		return nil
	}}
	verifier := uuid4() + uuid4()
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{"response_type": {"code"}, "client_id": {u.clientID}, "redirect_uri": {redirect}, "scope": {"openid"},
		"state": {uuid4()}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}}
	page, _, err := browse(ctx, bc, http.MethodGet, issuer+"/protocol/openid-connect/auth?"+q.Encode(), nil)
	if err != nil {
		return "", err
	}
	page, _, err = browse(ctx, bc, http.MethodPost, formAction(page), url.Values{"username": {user}, "password": {u.password}})
	if err != nil {
		return "", err
	}
	if !strings.Contains(page, `name="otp"`) {
		return "", fmt.Errorf("o Keycloak não pediu o TOTP depois da senha (%.200s)", page)
	}
	step := time.Now().Unix() / 30
	if u.lastStep[user] == step {
		time.Sleep(time.Until(time.Unix((step+1)*30, 0)) + 200*time.Millisecond)
	}
	now := time.Now()
	u.lastStep[user] = now.Unix() / 30
	_, loc, err := browse(ctx, bc, http.MethodPost, formAction(page), url.Values{"otp": {totp(u.totpSecret, now)}})
	if err != nil {
		return "", err
	}
	cb, _ := url.Parse(loc)
	code := cb.Query().Get("code")
	if code == "" {
		return "", fmt.Errorf("%w (%s)", errNoCode, loc)
	}
	form := url.Values{"grant_type": {"authorization_code"}, "client_id": {u.clientID}, "client_secret": {u.secret},
		"code": {code}, "redirect_uri": {redirect}, "code_verifier": {verifier}}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, issuer+"/protocol/openid-connect/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := hc.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%d %.200s", resp.StatusCode, raw)
	}
	var t struct {
		AccessToken string `json:"access_token"`
	}
	return t.AccessToken, json.Unmarshal(raw, &t)
}

var actionRe = regexp.MustCompile(`<form[^>]*action="([^"]+)"`)

func formAction(page string) string {
	m := actionRe.FindStringSubmatch(page)
	if m == nil {
		return ""
	}
	return html.UnescapeString(m[1])
}

// browse faz um passo do login e devolve a página (ou o Location do redirecionamento final).
func browse(ctx context.Context, c *http.Client, method, u string, form url.Values) (string, string, error) {
	if u == "" {
		return "", "", fmt.Errorf("formulário de login não encontrado")
	}
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, _ := http.NewRequestWithContext(ctx, method, u, body)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := c.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		return "", "", fmt.Errorf("%s %s: %d", method, u, resp.StatusCode)
	}
	return string(raw), resp.Header.Get("Location"), nil
}

// claims lê o payload do JWT (sem verificar: quem verifica são os serviços).
func claims(token string) map[string]any {
	parts := strings.Split(token, ".")
	out := map[string]any{}
	if len(parts) == 3 {
		raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

type smokeCase struct {
	CaseID        string   `json:"case_id"`
	CaseNumber    string   `json:"case_number"`
	TransferID    string   `json:"transfer_id"`
	Segment       string   `json:"segment"`
	AmountCents   int64    `json:"amount_cents"`
	Decision      string   `json:"decision"`
	FinalStatus   string   `json:"final_status"`
	Score         *float64 `json:"score"`
	ModelVersion  *string  `json:"model_version"`
	Status        string   `json:"status"`
	Assignee      *string  `json:"assignee"`
	Outcome       *string  `json:"outcome"`
	DecidedBy     *string  `json:"decided_by"`
	PolicyRev     *string  `json:"policy_revision"`
	MEDStatus     *string  `json:"med_status"`
	MEDProtocol   *string  `json:"med_protocol"`
	OpenedAt      string   `json:"opened_at"`
	SimulationRun *string  `json:"simulation_run_id"`
}

type policyView struct {
	Revision string `json:"revision"`
	Active   struct {
		ConfigID int64          `json:"config_id"`
		Config   map[string]any `json:"config"`
	} `json:"active"`
}

func getPolicy(ctx context.Context, token string) (int, policyView) {
	st, raw, _ := send(ctx, http.MethodGet, policyURL+"/policy/analista", token, nil, nil)
	var p policyView
	_ = json.Unmarshal(raw, &p)
	return st, p
}

func limitFor(p policyView, segment string) int64 {
	m, _ := p.Active.Config["limite_med_n2_centavos"].(map[string]any)
	f, _ := m[segment].(float64)
	return int64(f)
}

// auditRecords lê a trilha do caso pela API de casos (que consulta a auditoria central).
func auditRecords(ctx context.Context, token, caseID string) []map[string]any {
	_, raw, _ := send(ctx, http.MethodGet, casesURL+"/cases/"+caseID+"/audit", token, nil, nil)
	var out struct {
		Records []map[string]any `json:"records"`
	}
	_ = json.Unmarshal(raw, &out)
	return out.Records
}

func payloadData(rec map[string]any) map[string]any {
	p, _ := rec["payload"].(map[string]any)
	d, _ := p["data"].(map[string]any)
	return d
}

// waitAudit espera um registro que satisfaça match aparecer na trilha do caso.
func waitAudit(ctx context.Context, token, caseID string, wait time.Duration, match func(rec map[string]any) bool) map[string]any {
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) && ctx.Err() == nil {
		for _, rec := range auditRecords(ctx, token, caseID) {
			if match(rec) {
				return rec
			}
		}
		time.Sleep(time.Second)
	}
	return nil
}

func fase3(ctx context.Context, token string, n int) {
	fmt.Println("Fase 3: análise de fraude (casos, política do analista, MED)")
	fmt.Println(stringsRepeat("-", 60))

	users := labAnalystSecret(ctx)
	step(users.secret != "" && users.totpSecret != "", "client lab-analista e usuários de laboratório lidos do Vault")
	n1, err := users.login(ctx, "lab.n1")
	step(err == nil, "lab.n1 (analista N1) entrou com senha + TOTP %s", errOrEmpty(err))
	g1, err1 := users.login(ctx, "lab.gestor1")
	g2, err2 := users.login(ctx, "lab.gestor2")
	step(err1 == nil && err2 == nil, "lab.gestor1 e lab.gestor2 (gestores de risco) entraram %s%s", errOrEmpty(err1), errOrEmpty(err2))
	if err != nil || err1 != nil || err2 != nil {
		return
	}
	c := claims(n1)
	step(c["auth_time"] != nil && c["actor_type"] == "human", "token humano com auth_time (%v) e segmentos %v", c["auth_time"], c["segmentos_permitidos"])

	// 0. Política carregada.
	st, pol := getPolicy(ctx, g1)
	step(st == http.StatusOK && pol.Revision != "", "serviço de políticas: bundle analista na revisão %s (%d)", pol.Revision, st)

	// 1. Casos a partir do tráfego do simulador.
	start := time.Now().UTC()
	runID := startRun(ctx, token, map[string]any{"mode": "continuous", "tps": 100, "total_transfers": max(n, 200), "seed": time.Now().Unix() % 1000,
		"fraud_ratio": 0.3, "step_up_mode": "auto"})
	step(runID != "", "execução do simulador com 30%% de cenários de fraude (%s)", runID)
	waitRun(ctx, token, runID)

	var target *smokeCase
	var opened int
	// Até 4 min: depois de um check-fase2 grande o core ainda está liquidando a fila no SPI.
	deadline := time.Now().Add(4 * time.Minute)
	lastRun := time.Now()
	for time.Now().Before(deadline) && target == nil {
		_, raw, _ := send(ctx, http.MethodGet, casesURL+"/cases?view=unassigned&limit=200", n1, nil, nil)
		var list struct {
			Items []smokeCase `json:"items"`
		}
		_ = json.Unmarshal(raw, &list)
		opened = 0
		for i := range list.Items {
			it := &list.Items[i]
			t, _ := time.Parse(time.RFC3339Nano, it.OpenedAt)
			if t.Before(start) {
				continue
			}
			opened++
			// MED só faz sentido em transferência liquidada, e dentro do limite do N2. A
			// liquidação no SPI é assíncrona (o core liquida em lotes): com fila (CI, depois
			// do check-fase2) um caso COMPLETED ainda pode estar PENDING, e a política nega.
			if target == nil && it.FinalStatus == "COMPLETED" && it.AmountCents <= limitFor(pol, it.Segment) &&
				settled(ctx, token, it.TransferID) {
				target = it
			}
		}
		if target == nil {
			// Poucos casos por execução (uns 5): às vezes nenhum é COMPLETED dentro do
			// limite do N2. Sem candidato liquidado em 1 min, gera mais tráfego.
			if time.Since(lastRun) > time.Minute {
				extra := startRun(ctx, token, map[string]any{"mode": "continuous", "tps": 100, "total_transfers": 200,
					"seed": time.Now().Unix() % 1000, "fraud_ratio": 0.3, "step_up_mode": "auto"})
				fmt.Printf("   nenhum caso liquidado dentro do limite ainda (%d abertos): mais uma execução %s\n", opened, extra)
				lastRun = time.Now()
			}
			time.Sleep(3 * time.Second)
		}
	}
	step(opened > 0, "%d casos abertos a partir das decisões do motor nesta execução", opened)
	step(target != nil, "caso com transferência liquidada dentro do limite do N2 para o MED")
	if target == nil {
		return
	}
	fmt.Printf("   caso %s: %s %s R$ %.2f score %s modelo %s\n", target.CaseNumber, target.Segment, target.Decision,
		float64(target.AmountCents)/100, fnum(target.Score), deref(target.ModelVersion))
	casePath := casesURL + "/cases/" + target.CaseID

	// 2. N1 tenta o MED: a política nega, com motivo.
	st, raw, _ := send(ctx, http.MethodPost, casePath+"/med", n1,
		map[string]any{"justification": "teste de fumaça: N1 tentando pedir MED", "typology": "conta_laranja"}, nil)
	var denied struct {
		Error string   `json:"error"`
		Deny  []string `json:"deny"`
	}
	_ = json.Unmarshal(raw, &denied)
	step(st == http.StatusForbidden && denied.Error == "policy_denied" && len(denied.Deny) > 0,
		"N1 pede MED: %d negado pela política (%s)", st, strings.Join(denied.Deny, "; "))
	rec := waitAudit(ctx, n1, target.CaseID, 30*time.Second, func(r map[string]any) bool {
		d := payloadData(r)
		return r["event_type"] == "med.requested" && d["status"] == "denied" && r["actor_id"] == "lab.n1"
	})
	step(rec != nil, "negação do N1 na auditoria: med.requested denied (seq %v)", val(rec, "seq"))
	if rec != nil {
		pd, _ := payloadData(rec)["policy"].(map[string]any)
		step(pd != nil && pd["revision"] != nil && fmt.Sprint(pd["deny"]) != "[]", "motivo e revisão da política registrados: %v · %v",
			val(pd, "deny"), val(pd, "revision"))
	}

	// 3. N2 assume e pede o MED. O login acabou de acontecer: o MFA está recente.
	n2, err := users.login(ctx, "lab.n2")
	step(err == nil, "lab.n2 (analista N2) entrou com senha + TOTP %s", errOrEmpty(err))
	if err != nil {
		return
	}
	st, raw, _ = send(ctx, http.MethodPost, casePath+"/assign", n2, map[string]any{}, nil)
	step(st == http.StatusOK, "N2 assume o caso (%d %.120s)", st, raw)
	t0 := time.Now()
	st, raw, _ = send(ctx, http.MethodPost, casePath+"/med", n2,
		map[string]any{"justification": "teste de fumaça: chave nova recebendo de várias vítimas", "typology": "conta_laranja"}, nil)
	var medRes struct {
		Case smokeCase `json:"case"`
		MED  struct {
			Status   string  `json:"status"`
			Protocol *string `json:"protocol"`
			Revision string  `json:"policy_revision"`
		} `json:"med"`
	}
	_ = json.Unmarshal(raw, &medRes)
	step(st == http.StatusOK && medRes.MED.Status == "executed" && medRes.MED.Protocol != nil,
		"N2 pede MED: %d %s protocolo %s em %d ms (%.160s)", st, medRes.MED.Status, deref(medRes.MED.Protocol),
		time.Since(t0).Milliseconds(), raw)
	_, raw, _ = send(ctx, http.MethodGet, casePath, n2, nil, nil)
	var det struct {
		Case smokeCase `json:"case"`
	}
	_ = json.Unmarshal(raw, &det)
	cs := det.Case
	step(cs.MEDProtocol != nil && medRes.MED.Protocol != nil && *cs.MEDProtocol == *medRes.MED.Protocol && cs.Status == "decided" &&
		deref(cs.Outcome) == "fraud", "caso %s decidido como fraude com o protocolo %s", cs.CaseNumber, deref(cs.MEDProtocol))

	medRec := waitAudit(ctx, n2, target.CaseID, 30*time.Second, func(r map[string]any) bool {
		d := payloadData(r)
		return r["event_type"] == "med.requested" && d["status"] == "executed"
	})
	step(medRec != nil && medRes.MED.Protocol != nil && payloadData(medRec)["protocol"] == *medRes.MED.Protocol,
		"protocolo na auditoria: med.requested executed por %v (seq %v)", val(medRec, "actor_id"), val(medRec, "seq"))

	// 4. Reconstrução da decisão pela auditoria.
	decided := waitAudit(ctx, n2, target.CaseID, 30*time.Second, func(r map[string]any) bool { return r["event_type"] == "case.decided" })
	engine := waitAudit(ctx, n2, target.CaseID, 10*time.Second, func(r map[string]any) bool {
		return r["event_type"] == "pix.transfer.decided"
	})
	if decided != nil {
		d := payloadData(decided)
		by, _ := d["decided_by"].(map[string]any)
		step(d["transfer_id"] == target.TransferID && d["score"] != nil && d["model_version"] != nil && by["id"] == "lab.n2" &&
			d["policy_version"] != nil && d["med_protocol"] != nil,
			"auditoria reconstrói a decisão: transação %.8s…, score %v, modelo %v, decidido por %v (MFA há %vs), política %v",
			d["transfer_id"], d["score"], d["model_version"], by["id"], by["mfa_age_s"], d["policy_version"])
	} else {
		step(false, "case.decided na auditoria")
	}
	step(engine != nil, "decisão do motor (pix.transfer.decided) na mesma trilha (seq %v)", val(engine, "seq"))

	// 5. data.config com quatro olhos chega à API de casos sem reiniciar.
	fourEyes(ctx, n2, g1, g2, target.CaseID, pol)
}

func fourEyes(ctx context.Context, reader, g1, g2, caseID string, pol policyView) {
	orig := pol.Active.Config
	changed := map[string]any{}
	for k, v := range orig {
		changed[k] = v
	}
	minChars, _ := orig["justificativa_min_caracteres"].(float64)
	changed["justificativa_min_caracteres"] = minChars + 1

	propose := func(token string, cfg map[string]any, why string) int64 {
		st, raw, _ := send(ctx, http.MethodPost, policyURL+"/policy/analista/proposals", token,
			map[string]any{"config": cfg, "justification": why}, nil)
		var v struct {
			ConfigID int64 `json:"config_id"`
		}
		_ = json.Unmarshal(raw, &v)
		step(st == http.StatusCreated && v.ConfigID > 0, "proposta de data.config #%d (%d)", v.ConfigID, st)
		return v.ConfigID
	}
	approve := func(token string, id int64) (int, string) {
		st, raw, _ := send(ctx, http.MethodPost, fmt.Sprintf("%s/policy/proposals/%d/approve", policyURL, id), token,
			map[string]any{"note": "teste de fumaça"}, nil)
		var out struct {
			Revision string `json:"revision"`
		}
		_ = json.Unmarshal(raw, &out)
		return st, out.Revision
	}
	waitRevision := func(rev string) time.Duration {
		t0 := time.Now()
		for time.Since(t0) < 30*time.Second && ctx.Err() == nil {
			_, raw, _ := send(ctx, http.MethodGet, casesURL+"/cases/"+caseID, reader, nil, nil)
			var d struct {
				PolicyRevision string `json:"policy_revision"`
			}
			_ = json.Unmarshal(raw, &d)
			if d.PolicyRevision == rev {
				return time.Since(t0)
			}
			time.Sleep(250 * time.Millisecond)
		}
		return -1
	}

	id := propose(g1, changed, "teste de fumaça: justificativa mínima +1 caractere")
	st, _ := approve(g1, id)
	step(st == http.StatusForbidden, "quem propôs não aprova (quatro olhos): %d", st)
	st, rev := approve(g2, id)
	step(st == http.StatusOK && rev != "", "outro gestor aprova: revisão %s (%d)", rev, st)
	if rev != "" {
		took := waitRevision(rev)
		step(took >= 0 && took < 15*time.Second, "API de casos usa a revisão nova em %.1f s, sem reiniciar", took.Seconds())
	}
	// Desfaz: agora o gestor 2 propõe e o 1 aprova.
	id = propose(g2, orig, "teste de fumaça: volta ao valor anterior")
	st, rev = approve(g1, id)
	ok := st == http.StatusOK && waitRevision(rev) >= 0
	step(ok, "data.config restaurado (revisão %s)", rev)
}

// settled diz se o core já liquidou a transferência no SPI (SETTLED com e2e_id).
func settled(ctx context.Context, token, transferID string) bool {
	st, raw, _ := send(ctx, http.MethodGet, coreURL+"/pix/transfers/"+transferID, token, nil, nil)
	var t struct {
		SettlementStatus *string `json:"settlement_status"`
		E2EID            *string `json:"e2e_id"`
	}
	if st != http.StatusOK || json.Unmarshal(raw, &t) != nil {
		return false
	}
	return t.SettlementStatus != nil && *t.SettlementStatus == "SETTLED" && t.E2EID != nil
}
