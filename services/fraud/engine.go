package main

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"sync"
	"time"
)

// Motor provisório da fase 1: regras rígidas e um score por regras, atrás do contrato
// final do POST /fraud/evaluate. Na fase 2 o score vira o XGBoost calibrado e as
// features passam a vir do Redis; as faixas por segmento continuam as mesmas.

const ModelVersion = "regras-v0.1"

//go:embed bands.json
var bandsJSON []byte

// Band são os cortes de um segmento.
type Band struct {
	Flag   float64 `json:"flag"`
	StepUp float64 `json:"step_up"`
	Block  float64 `json:"block"`
}

// Bands é a política de faixas versionada.
type Bands struct {
	PolicyVersion string          `json:"policy_version"`
	Segments      map[string]Band `json:"segments"`
}

func LoadBands(raw []byte) (*Bands, error) {
	if raw == nil {
		raw = bandsJSON
	}
	var b Bands
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, err
	}
	for _, s := range []string{"varejo", "alta_renda", "pj"} {
		band, ok := b.Segments[s]
		if !ok || !(band.Flag < band.StepUp && band.StepUp < band.Block) {
			return nil, fmt.Errorf("faixas: segmento %s ausente ou fora de ordem", s)
		}
	}
	return &b, nil
}

// Decide aplica as faixas ao score.
func (b *Bands) Decide(segment string, score float64) string {
	band, ok := b.Segments[segment]
	if !ok {
		band = b.Segments["varejo"]
	}
	switch {
	case score >= band.Block:
		return "BLOCKED"
	case score >= band.StepUp:
		return "STEP_UP"
	case score >= band.Flag:
		return "APPROVED_FLAGGED"
	default:
		return "APPROVED"
	}
}

// Request é o corpo do POST /fraud/evaluate.
type Request struct {
	TransferID       string    `json:"transfer_id"`
	CustomerID       string    `json:"customer_id"`
	AccountID        string    `json:"account_id"`
	Segment          string    `json:"segment"`
	AmountCents      int64     `json:"amount_cents"`
	AccountCreatedAt time.Time `json:"account_created_at"`
	Destination      struct {
		PixKey       string     `json:"pix_key"`
		KeyType      string     `json:"key_type"`
		ISPB         string     `json:"ispb"`
		HolderType   string     `json:"holder_type"`
		KeyCreatedAt *time.Time `json:"key_created_at"`
		Flagged      bool       `json:"flagged"`
	} `json:"destination"`
	Device struct {
		ID *string `json:"id"`
	} `json:"device"`
	Geo *struct {
		Lat float64 `json:"lat"`
		Lon float64 `json:"lon"`
	} `json:"geo"`
	RequestedAt     time.Time `json:"requested_at"`
	SimulationRunID *string   `json:"simulation_run_id"`
}

// Reason é um motivo do score.
type Reason struct {
	Feature      string  `json:"feature"`
	Value        any     `json:"value"`
	Contribution float64 `json:"contribution"`
}

// Result é a avaliação.
type Result struct {
	TransferID    string   `json:"transfer_id"`
	Score         float64  `json:"score"`
	Decision      string   `json:"decision"`
	Reasons       []Reason `json:"reasons"`
	RulesHit      []string `json:"rules_hit"`
	ModelVersion  string   `json:"model_version"`
	PolicyVersion string   `json:"policy_version"`
	LatencyMs     float64  `json:"latency_ms"`
}

// customerState e payeeState são a "feature store" provisória, em memória.
type customerState struct {
	avgAmount float64 // média móvel exponencial do valor
	n         int
	payees    map[string]time.Time
	devices   map[string]time.Time
	lastGeo   *[2]float64
	recent    []time.Time // requested_at das últimas transações (1 h)
}

type payeeState struct {
	payers map[string]time.Time // pagador -> última vez (24 h)
}

// Engine guarda o estado e as regras.
type Engine struct {
	mu        sync.Mutex
	bands     *Bands
	blocklist map[string]bool
	loc       *time.Location
	customers map[string]*customerState
	payees    map[string]*payeeState
	latest    time.Time // maior requested_at visto (o relógio pode ser simulado)
}

func NewEngine(b *Bands, blocklist []string, loc *time.Location) *Engine {
	bl := map[string]bool{}
	for _, k := range blocklist {
		bl[k] = true
	}
	return &Engine{bands: b, blocklist: bl, loc: loc, customers: map[string]*customerState{}, payees: map[string]*payeeState{}}
}

// Valor típico por segmento, usado até o cliente ter histórico.
var segmentTypical = map[string]float64{"varejo": 25_000, "alta_renda": 150_000, "pj": 400_000}

func sigmoid(z float64) float64 { return 1 / (1 + math.Exp(-z)) }

func haversineKm(a, b [2]float64) float64 {
	const r = 6371.0
	la1, la2 := a[0]*math.Pi/180, b[0]*math.Pi/180
	dla, dlo := la2-la1, (b[1]-a[1])*math.Pi/180
	h := math.Sin(dla/2)*math.Sin(dla/2) + math.Cos(la1)*math.Cos(la2)*math.Sin(dlo/2)*math.Sin(dlo/2)
	return 2 * r * math.Asin(math.Sqrt(h))
}

// Evaluate calcula as features olhando só o passado do cliente e do recebedor, aplica
// as regras e as faixas e só então atualiza o estado com a transação atual.
func (e *Engine) Evaluate(req Request) Result {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := req.RequestedAt
	res := Result{TransferID: req.TransferID, ModelVersion: ModelVersion, PolicyVersion: e.bands.PolicyVersion,
		RulesHit: []string{}, Reasons: []Reason{}}

	cs := e.customers[req.CustomerID]
	if cs == nil {
		cs = &customerState{payees: map[string]time.Time{}, devices: map[string]time.Time{}}
		e.customers[req.CustomerID] = cs
	}
	ps := e.payees[req.Destination.PixKey]
	if ps == nil {
		ps = &payeeState{payers: map[string]time.Time{}}
		e.payees[req.Destination.PixKey] = ps
	}

	// Regras rígidas: a decisão sai na hora, sem score.
	if req.Destination.Flagged {
		res.RulesHit = append(res.RulesHit, "chave_marcada_dict")
	}
	if e.blocklist[req.Destination.PixKey] {
		res.RulesHit = append(res.RulesHit, "chave_em_lista_de_bloqueio")
	}

	type feat struct {
		name  string
		value any
		w     float64
	}
	var feats []feat
	add := func(name string, value any, w float64) {
		if w != 0 {
			feats = append(feats, feat{name, value, w})
		}
	}

	_, knownPayee := cs.payees[req.Destination.PixKey]
	add("payee_new_for_customer", !knownPayee, map[bool]float64{true: 1.2, false: 0}[!knownPayee])

	if req.Destination.KeyCreatedAt != nil {
		age := now.Sub(*req.Destination.KeyCreatedAt).Hours() / 24
		if age < 7 {
			add("payee_key_age_days", math.Round(age*10)/10, 1.5*(7-math.Max(age, 0))/7)
		}
	}

	distinct := 0
	for payer, t := range ps.payers {
		if payer != req.CustomerID && now.Sub(t) <= 24*time.Hour {
			distinct++
		}
	}
	if distinct >= 2 {
		add("payee_distinct_payers_24h", distinct, math.Min(0.6*float64(distinct-1), 3.0))
	}

	n1h := 0
	for _, t := range cs.recent {
		if now.Sub(t) <= time.Hour && !t.After(now) {
			n1h++
		}
	}
	if n1h >= 3 {
		add("customer_tx_count_1h", n1h, math.Min(0.5*float64(n1h-2), 3.0))
	}

	if req.Device.ID != nil && *req.Device.ID != "" && len(cs.devices) > 0 {
		if _, ok := cs.devices[*req.Device.ID]; !ok {
			add("device_new", true, 1.5)
		}
	}

	if req.Geo != nil && cs.lastGeo != nil {
		if d := haversineKm(*cs.lastGeo, [2]float64{req.Geo.Lat, req.Geo.Lon}); d > 300 {
			add("geo_distance_km", math.Round(d), 1.2)
		}
	}

	if h := now.In(e.loc).Hour(); h < 6 {
		add("hour_of_day", h, 1.0)
	}

	typical := segmentTypical[req.Segment]
	if cs.n >= 3 {
		typical = cs.avgAmount
	}
	if ratio := float64(req.AmountCents) / math.Max(typical, 1); ratio > 1.5 {
		add("amount_vs_customer_avg", math.Round(ratio*10)/10, math.Min(0.8*math.Log2(ratio), 3.0))
	}

	if age := now.Sub(req.AccountCreatedAt).Hours() / 24; !req.AccountCreatedAt.IsZero() && age < 30 {
		add("account_age_days", math.Round(age), 0.5)
	}

	z := -4.0
	for _, f := range feats {
		z += f.w
	}
	res.Score = math.Round(sigmoid(z)*10000) / 10000
	sort.Slice(feats, func(i, j int) bool { return feats[i].w > feats[j].w })
	for i, f := range feats {
		if i == 5 {
			break
		}
		res.Reasons = append(res.Reasons, Reason{Feature: f.name, Value: f.value, Contribution: math.Round(f.w*1000) / 1000})
	}
	if len(res.RulesHit) > 0 {
		res.Decision = "BLOCKED"
		res.Score = math.Max(res.Score, 0.99)
	} else {
		res.Decision = e.bands.Decide(req.Segment, res.Score)
	}

	// Atualiza o estado com a transação atual (para as próximas).
	cs.n++
	if cs.n == 1 {
		cs.avgAmount = float64(req.AmountCents)
	} else {
		cs.avgAmount = 0.9*cs.avgAmount + 0.1*float64(req.AmountCents)
	}
	cs.payees[req.Destination.PixKey] = now
	if req.Device.ID != nil && *req.Device.ID != "" {
		cs.devices[*req.Device.ID] = now
	}
	if req.Geo != nil && cs.lastGeo == nil {
		g := [2]float64{req.Geo.Lat, req.Geo.Lon}
		cs.lastGeo = &g // a localização de referência é a primeira (casa do cliente)
	}
	if now.After(e.latest) {
		e.latest = now
	}
	kept := cs.recent[:0]
	for _, t := range cs.recent {
		if now.Sub(t) <= time.Hour {
			kept = append(kept, t)
		}
	}
	cs.recent = append(kept, now)
	ps.payers[req.CustomerID] = now
	return res
}

// Prune descarta o estado antigo em relação ao relógio das transações (que pode ser
// simulado), para a memória não crescer sem fim.
func (e *Engine) Prune(olderThan time.Duration) (customers, payees int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	cut := e.latest.Add(-olderThan)
	for id, ps := range e.payees {
		for p, t := range ps.payers {
			if t.Before(cut) {
				delete(ps.payers, p)
			}
		}
		if len(ps.payers) == 0 {
			delete(e.payees, id)
		}
	}
	for id, cs := range e.customers {
		for k, t := range cs.payees {
			if t.Before(cut) {
				delete(cs.payees, k)
			}
		}
		if len(cs.devices) > 50 {
			cs.devices = map[string]time.Time{}
		}
		if len(cs.recent) == 0 || cs.recent[len(cs.recent)-1].Before(cut) {
			if len(cs.payees) == 0 {
				delete(e.customers, id)
			}
		}
	}
	return len(e.customers), len(e.payees)
}
