package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"sync"
	"time"
)

// CaseContext é o JSON de GET /cases/{id}/context (API de casos), sem máscara.
type CaseContext struct {
	Case     *caseJSON `json:"case"`
	Transfer *struct {
		RequestedAt  *time.Time      `json:"requested_at"`
		DeviceID     *string         `json:"device_id"`
		Reasons      json.RawMessage `json:"reasons"`
		RulesHit     json.RawMessage `json:"rules_hit"`
		StepUpResult *string         `json:"step_up_result"`
	} `json:"transfer"`
	DestPixKey *string `json:"dest_pix_key"`
	Customer   struct {
		Segment           string     `json:"segment"`
		AccountCreatedAt  *time.Time `json:"account_created_at"`
		Transfers30d      int64      `json:"transfers_30d"`
		AvgAmountCents    *float64   `json:"avg_amount_cents"`
		DistinctPayees    int64      `json:"distinct_payees"`
		FirstSeen         *time.Time `json:"first_seen"`
		DeviceSeenBefore  bool       `json:"device_seen_before"`
		PayeeSeenBefore   bool       `json:"payee_seen_before"`
		OtherOpenCases    int64      `json:"other_open_cases"`
		ConfirmedFraudOld int64      `json:"confirmed_fraud_cases"`
	} `json:"customer"`
	Recipient struct {
		KeyType         *string    `json:"key_type"`
		ISPB            *string    `json:"ispb"`
		HolderType      *string    `json:"holder_type"`
		KeyCreatedAt    *time.Time `json:"key_created_at"`
		KeyAgeDays      *float64   `json:"key_age_days"`
		Flagged         *bool      `json:"flagged"`
		Received24h     int64      `json:"received_24h"`
		Received24hSum  int64      `json:"received_24h_cents"`
		DistinctSenders int64      `json:"distinct_senders"`
		CasesOpen       int64      `json:"cases_open"`
		CasesFraud      int64      `json:"cases_fraud"`
	} `json:"recipient"`
	Timeline []struct {
		TransferID  string    `json:"transfer_id"`
		RequestedAt time.Time `json:"requested_at"`
		AmountCents int64     `json:"amount_cents"`
		Decision    *string   `json:"decision"`
		DestPixKey  string    `json:"dest_pix_key"`
		IsCase      bool      `json:"is_case_transfer"`
	} `json:"timeline"`
	Similar []struct {
		CaseNumber string   `json:"case_number"`
		Link       string   `json:"link"`
		Status     string   `json:"status"`
		Outcome    *string  `json:"outcome"`
		Typology   *string  `json:"typology"`
		Score      *float64 `json:"score"`
		Amount     int64    `json:"amount_cents"`
	} `json:"similar_cases"`
	RecipientPayers []peer `json:"recipient_payers"`
	DevicePeers     []peer `json:"device_peers"`
}

type caseJSON = struct {
	CaseID             string    `json:"case_id"`
	CaseNumber         string    `json:"case_number"`
	TransferID         string    `json:"transfer_id"`
	CustomerID         string    `json:"customer_id"`
	Segment            string    `json:"segment"`
	AmountCents        int64     `json:"amount_cents"`
	Decision           string    `json:"decision"`
	FinalStatus        string    `json:"final_status"`
	Score              *float64  `json:"score"`
	ModelVersion       *string   `json:"model_version"`
	FraudPolicyVersion *string   `json:"fraud_policy_version"`
	Priority           float64   `json:"priority"`
	Status             string    `json:"status"`
	Outcome            *string   `json:"outcome"`
	Typology           *string   `json:"typology"`
	MEDStatus          *string   `json:"med_status"`
	TraceID            *string   `json:"trace_id"`
	OpenedAt           time.Time `json:"opened_at"`
	SLADueAt           time.Time `json:"sla_due_at"`
}

type peer struct {
	CustomerID string `json:"customer_id"`
	Transfers  int64  `json:"transfers"`
	Fraud      bool   `json:"fraud"`
}

// View é o caso já pseudonimizado: valor real -> token, por tipo.
type View struct {
	tokens map[[2]string]string
}

// Tok devolve o token de um valor (ou "" se o valor não pertence ao caso).
func (v *View) Tok(kind, value string) string {
	if value == "" {
		return ""
	}
	return v.tokens[[2]string{kind, value}]
}

// Entities lista os tokens que pertencem ao caso (para a regra "entidades só do caso").
func (v *View) Entities() []string {
	out := make([]string, 0, len(v.tokens))
	for _, t := range v.tokens {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// Pseudonymizer troca os identificadores do contexto por tokens.
type Pseudonymizer interface {
	Map(ctx context.Context, cc *CaseContext) (*View, error)
}

type pair struct{ kind, value string }

// valuesOf lista o que precisa de token no contexto do caso.
func valuesOf(cc *CaseContext) []pair {
	seen := map[pair]bool{}
	var out []pair
	add := func(kind, value string) {
		p := pair{kind, value}
		if value != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	c := cc.Case
	add("cliente", c.CustomerID)
	add("transferencia", c.TransferID)
	if cc.DestPixKey != nil {
		add("chave_pix", *cc.DestPixKey)
	}
	if cc.Transfer != nil && cc.Transfer.DeviceID != nil {
		add("aparelho", *cc.Transfer.DeviceID)
	}
	for _, t := range cc.Timeline {
		add("transferencia", t.TransferID)
		add("chave_pix", t.DestPixKey)
	}
	for _, p := range cc.RecipientPayers {
		add("cliente", p.CustomerID)
	}
	for _, p := range cc.DevicePeers {
		add("cliente", p.CustomerID)
	}
	return out
}

// pseudoHTTP chama o pseudonimizador, com cache local (o token de um valor nunca muda).
type pseudoHTTP struct {
	url string
	hc  *http.Client

	mu    sync.RWMutex
	cache map[pair]string
}

func NewPseudoHTTP(url string, hc *http.Client) *pseudoHTTP {
	return &pseudoHTTP{url: url, hc: hc, cache: map[pair]string{}}
}

func (p *pseudoHTTP) Map(ctx context.Context, cc *CaseContext) (*View, error) {
	v := &View{tokens: map[[2]string]string{}}
	var missing []pair
	p.mu.RLock()
	for _, it := range valuesOf(cc) {
		if t, ok := p.cache[it]; ok {
			v.tokens[[2]string{it.kind, it.value}] = t
		} else {
			missing = append(missing, it)
		}
	}
	p.mu.RUnlock()
	if len(missing) == 0 {
		return v, nil
	}
	items := make([]map[string]string, len(missing))
	for i, m := range missing {
		items[i] = map[string]string{"kind": m.kind, "value": m.value}
	}
	body, _ := json.Marshal(map[string]any{"items": items})
	raw, err := doJSON(ctx, p.hc, http.MethodPost, p.url+"/pseudonymize", body)
	if err != nil {
		return nil, err
	}
	var res struct {
		Tokens []string `json:"tokens"`
	}
	if err := json.Unmarshal(raw, &res); err != nil || len(res.Tokens) != len(missing) {
		return nil, bytes.ErrTooLarge
	}
	p.mu.Lock()
	if len(p.cache) > 100_000 {
		p.cache = map[pair]string{}
	}
	for i, m := range missing {
		p.cache[m] = res.Tokens[i]
		v.tokens[[2]string{m.kind, m.value}] = res.Tokens[i]
	}
	p.mu.Unlock()
	return v, nil
}

// noPseudo: o mcp-conhecimento não entrega dado do caso, só documentos.
type noPseudo struct{}

func (noPseudo) Map(context.Context, *CaseContext) (*View, error) {
	return &View{tokens: map[[2]string]string{}}, nil
}
