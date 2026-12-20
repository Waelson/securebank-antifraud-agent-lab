package main

import (
	"bytes"
	"container/heap"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math"
	"math/rand/v2"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
	"golang.org/x/time/rate"

	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/kafkax"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/otelx"
)

// RunRequest é o corpo do POST /runs.
type RunRequest struct {
	Mode                 string     `json:"mode"`
	TPS                  float64    `json:"tps"`
	TotalTransfers       *int       `json:"total_transfers,omitempty"`
	DurationS            *int       `json:"duration_s,omitempty"`
	FraudRatio           *float64   `json:"fraud_ratio,omitempty"`
	Seed                 int64      `json:"seed"`
	ScenarioIDs          []string   `json:"scenario_ids"`
	InstancesPerScenario int        `json:"instances_per_scenario,omitempty"`
	AccountIDs           []string   `json:"account_ids,omitempty"`
	StepUpMode           string     `json:"step_up_mode"`
	SimulatedStart       *time.Time `json:"simulated_start,omitempty"`
}

const legitScenario = "trafego-normal"

// O simulador é de eventos discretos: o relógio simulado anda pelos intervalos dos
// eventos (chegadas do tráfego normal e passos dos cenários), e o ritmo real é dado só
// pelo TPS. Assim 10 mil transações cobrem dias simulados em poucos minutos reais, e as
// janelas de 1 h e 24 h do antifraude enxergam um comportamento plausível.

type event struct {
	at    time.Time
	inst  *instance // nil = chegada do tráfego normal
	step  int
	n     int
	index int
}

type eventHeap []*event

func (h eventHeap) Len() int { return len(h) }
func (h eventHeap) Less(i, j int) bool {
	if h[i].at.Equal(h[j].at) {
		return h[i].index < h[j].index
	}
	return h[i].at.Before(h[j].at)
}
func (h eventHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *eventHeap) Push(x any)   { *h = append(*h, x.(*event)) }
func (h *eventHeap) Pop() any {
	old := *h
	e := old[len(old)-1]
	*h = old[:len(old)-1]
	return e
}

type instance struct {
	id     string
	sc     *Scenario
	payer  *SimAccount
	mule   SimPayee
	device string
	geo    [2]float64
}

// Job é uma transferência pronta para enviar ao core.
type Job struct {
	ScenarioID     string
	InstanceID     string
	Label          string
	StepUpResponse string
	Account        *SimAccount
	PixKey         string
	AmountCents    int64
	DeviceID       string
	Geo            [2]float64
	SimulatedAt    time.Time
	N              int
}

// hourWeight é a chance de um cliente legítimo transacionar em cada hora (São Paulo).
var hourWeight = [24]float64{0.03, 0.02, 0.02, 0.02, 0.02, 0.05, 0.2, 0.4, 0.8, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0.9, 0.8, 0.7, 0.5, 0.3, 0.1}

// Generator produz os jobs de uma execução de forma determinística pela seed.
type Generator struct {
	req        RunRequest
	rnd        *rand.Rand
	loc        *time.Location
	scenarios  []*Scenario
	accounts   []*SimAccount
	victims    []*SimAccount
	pop        *Population
	events     eventHeap
	seq        int
	pStart     float64
	legitRate  float64 // chegadas por segundo simulado
	generated  int
	instanceNo int
}

func NewGenerator(req RunRequest, scenarios []*Scenario, pop *Population, loc *time.Location, start time.Time) (*Generator, error) {
	g := &Generator{req: req, rnd: rand.New(rand.NewPCG(uint64(req.Seed), uint64(req.Seed)^0xa5a5)), loc: loc,
		scenarios: scenarios, pop: pop}
	selected := map[string]bool{}
	for _, id := range req.AccountIDs {
		selected[id] = true
	}
	for i := range pop.Accounts {
		a := &pop.Accounts[i]
		if len(selected) == 0 || selected[a.AccountID] {
			g.accounts = append(g.accounts, a)
			if a.Role == "vitima" {
				g.victims = append(g.victims, a)
			}
		}
	}
	if len(g.accounts) == 0 {
		return nil, fmt.Errorf("nenhuma conta sintética disponível: gere contas antes")
	}
	if len(g.victims) == 0 {
		g.victims = g.accounts
	}
	if len(pop.Mules) == 0 || len(pop.Legit) == 0 {
		return nil, fmt.Errorf("população sem recebedores: gere contas antes")
	}
	// 3 PIX por cliente por dia, em média, antes do ajuste por horário.
	g.legitRate = float64(len(g.accounts)) * 3 / 86400 / 0.55
	if req.Mode == "continuous" {
		if len(scenarios) > 0 && req.FraudRatio != nil && *req.FraudRatio > 0 {
			var l float64
			for _, s := range scenarios {
				l += float64(s.Transfers)
			}
			l /= float64(len(scenarios))
			r := math.Min(*req.FraudRatio, 0.99)
			g.pStart = r / (l*(1-r) + r)
		}
		g.push(&event{at: g.nextLegit(start)})
	} else {
		k := max(req.InstancesPerScenario, 1)
		for i := 0; i < k; i++ {
			for _, s := range scenarios {
				g.startInstance(s, start.Add(time.Duration(g.rnd.IntN(3600))*time.Second))
			}
		}
	}
	return g, nil
}

func (g *Generator) push(e *event) {
	g.seq++
	e.index = g.seq
	heap.Push(&g.events, e)
}

func (g *Generator) nextLegit(t time.Time) time.Time {
	for {
		t = t.Add(time.Duration(g.rnd.ExpFloat64() / g.legitRate * float64(time.Second)))
		if g.rnd.Float64() < hourWeight[t.In(g.loc).Hour()] {
			return t
		}
	}
}

// alignHour leva t para a próxima janela pedida pelo cenário.
func (g *Generator) alignHour(t time.Time, hour string) time.Time {
	lt := t.In(g.loc)
	var from, to int
	switch hour {
	case "night":
		from, to = 0, 5
	case "business":
		from, to = 9, 18
	default:
		return t
	}
	if lt.Hour() >= from && lt.Hour() < to {
		return t
	}
	day := time.Date(lt.Year(), lt.Month(), lt.Day(), from, 0, 0, 0, g.loc)
	if !day.After(lt) {
		day = day.Add(24 * time.Hour)
	}
	return day.Add(time.Duration(g.rnd.IntN((to-from)*3600)) * time.Second)
}

func (g *Generator) startInstance(s *Scenario, at time.Time) {
	g.instanceNo++
	inst := &instance{id: fmt.Sprintf("%s-%d", s.ID, g.instanceNo), sc: s}
	pool := g.accounts
	if s.Steps[0].Payer.Pool == "vitima" {
		pool = g.victims
	}
	inst.payer = pool[g.rnd.IntN(len(pool))]
	inst.mule = g.pop.Mules[g.rnd.IntN(len(g.pop.Mules))]
	inst.device = fmt.Sprintf("dev-x%07x", g.rnd.Uint32()>>4)
	far := cities[g.rnd.IntN(len(cities))]
	for haversine(far, [2]float64{inst.payer.HomeLat, inst.payer.HomeLon}) < 500 {
		far = cities[g.rnd.IntN(len(cities))]
	}
	inst.geo = far
	g.push(&event{at: g.alignHour(at, s.Steps[0].Hour), inst: inst})
}

func haversine(a, b [2]float64) float64 {
	la1, la2 := a[0]*math.Pi/180, b[0]*math.Pi/180
	dla, dlo := la2-la1, (b[1]-a[1])*math.Pi/180
	h := math.Sin(dla/2)*math.Sin(dla/2) + math.Cos(la1)*math.Cos(la2)*math.Sin(dlo/2)*math.Sin(dlo/2)
	return 2 * 6371 * math.Asin(math.Sqrt(h))
}

func (g *Generator) jitter(a *SimAccount) [2]float64 {
	return [2]float64{a.HomeLat + g.rnd.NormFloat64()*0.01, a.HomeLon + g.rnd.NormFloat64()*0.01}
}

// Next devolve o próximo job e o relógio simulado; ok=false quando acabou.
func (g *Generator) Next() (Job, bool) {
	for g.events.Len() > 0 {
		e := heap.Pop(&g.events).(*event)
		if e.inst == nil { // chegada do tráfego normal
			g.push(&event{at: g.nextLegit(e.at)})
			if g.pStart > 0 && g.rnd.Float64() < g.pStart {
				g.startInstance(g.scenarios[g.rnd.IntN(len(g.scenarios))], e.at)
				continue
			}
			g.generated++
			return g.legitJob(e.at), true
		}
		g.generated++
		return g.stepJob(e), true
	}
	return Job{}, false
}

func (g *Generator) legitJob(at time.Time) Job {
	a := g.accounts[g.rnd.IntN(len(g.accounts))]
	j := Job{ScenarioID: legitScenario, Label: "legit", StepUpResponse: "confirm", Account: a, SimulatedAt: at,
		DeviceID: a.DeviceID, Geo: g.jitter(a), N: g.generated}
	if g.rnd.Float64() < 0.92 {
		j.PixKey = a.UsualPayees[g.rnd.IntN(len(a.UsualPayees))]
	} else {
		j.PixKey = g.pop.Legit[g.rnd.IntN(len(g.pop.Legit))].PixKey
	}
	j.AmountCents = max(100, int64(float64(a.AvgAmountCents)*math.Exp(g.rnd.NormFloat64()*0.6)))
	if g.rnd.Float64() < 0.02 {
		j.DeviceID = fmt.Sprintf("dev-n%07x", g.rnd.Uint32()>>4)
	}
	if g.rnd.Float64() < 0.03 {
		j.Geo = cities[g.rnd.IntN(len(cities))] // viagem
	}
	return j
}

func (g *Generator) stepJob(e *event) Job {
	inst, st := e.inst, &e.inst.sc.Steps[e.step]
	payer := inst.payer
	if st.Payer.Select == "distinct" {
		pool := g.accounts
		if st.Payer.Pool == "vitima" {
			pool = g.victims
		}
		payer = pool[g.rnd.IntN(len(pool))]
	}
	j := Job{ScenarioID: inst.sc.ID, InstanceID: inst.id, Label: inst.sc.Label, StepUpResponse: inst.sc.StepUpResponse,
		Account: payer, SimulatedAt: e.at, DeviceID: payer.DeviceID, Geo: g.jitter(payer), N: g.generated}
	switch st.Payee {
	case "usual":
		j.PixKey = payer.UsualPayees[g.rnd.IntN(len(payer.UsualPayees))]
	case "new_legit":
		j.PixKey = g.pop.Legit[g.rnd.IntN(len(g.pop.Legit))].PixKey
	case "flagged":
		if len(g.pop.Flagged) > 0 {
			j.PixKey = g.pop.Flagged[g.rnd.IntN(len(g.pop.Flagged))].PixKey
		} else {
			j.PixKey = inst.mule.PixKey
		}
	default:
		j.PixKey = inst.mule.PixKey
	}
	if st.Amount.MaxCents > 0 {
		j.AmountCents = st.Amount.MinCents + g.rnd.Int64N(st.Amount.MaxCents-st.Amount.MinCents+1)
	} else {
		f := st.Amount.AvgFactorMin + g.rnd.Float64()*(st.Amount.AvgFactorMax-st.Amount.AvgFactorMin)
		j.AmountCents = max(100, int64(float64(payer.AvgAmountCents)*f))
	}
	if st.Device == "new" {
		j.DeviceID = inst.device
	}
	if st.Geo == "far" {
		j.Geo = inst.geo
	}
	// Próximo passo da instância.
	next := &event{inst: inst, step: e.step, n: e.n + 1}
	if next.n >= st.Repeat {
		next.step, next.n = e.step+1, 0
	}
	if next.step < len(inst.sc.Steps) {
		ns := &inst.sc.Steps[next.step]
		gap := ns.Interval.MinS
		if ns.Interval.MaxS > ns.Interval.MinS {
			gap += g.rnd.IntN(ns.Interval.MaxS - ns.Interval.MinS + 1)
		}
		next.at = g.alignHour(e.at.Add(time.Duration(gap)*time.Second), ns.Hour)
		g.push(next)
	}
	return j
}

// ------------------------------------------------------------------ execução

// Run é uma execução em andamento.
type Run struct {
	ID        string
	Req       RunRequest
	CreatedBy string
	cancel    context.CancelFunc
	paused    atomic.Bool
	resume    chan struct{}
	mu        sync.Mutex
	stopped   bool
	sent      atomic.Int64
	answered  atomic.Int64
	errors    atomic.Int64
	done      chan struct{}
	actor     *kafkax.Actor
}

// Pause e Resume controlam o gerador.
func (r *Run) Pause() { r.paused.Store(true) }
func (r *Run) Resume() {
	if r.paused.Swap(false) {
		select {
		case r.resume <- struct{}{}:
		default:
		}
	}
}

// Stop encerra a execução a pedido do operador.
func (r *Run) Stop() {
	r.mu.Lock()
	r.stopped = true
	r.mu.Unlock()
	r.cancel()
}

// Sender envia os jobs ao core.
type Sender struct {
	CoreURL   string
	HTTP      *http.Client
	JaegerURL string
}

type coreTransfer struct {
	TransferID     *string         `json:"transfer_id"`
	Status         *string         `json:"status"`
	Decision       *string         `json:"decision"`
	Score          *float64        `json:"score"`
	Reasons        json.RawMessage `json:"reasons"`
	RulesHit       json.RawMessage `json:"rules_hit"`
	ModelVersion   *string         `json:"model_version"`
	FraudLatencyMs *float64        `json:"fraud_latency_ms"`
	StepUpResult   *string         `json:"step_up_result"`
	Error          *string         `json:"error"`
	Message        *string         `json:"message"`
}

// Send faz o POST /pix/transfers com um Idempotency-Key estável e uma nova tentativa
// em erro de rede (o mesmo key garante que não há lançamento duplicado).
func (s *Sender) Send(ctx context.Context, runID string, j Job) (*LogLine, error) {
	ctx, span := tracer.Start(ctx, "simulator.pix_transfer", trace.WithNewRoot(), trace.WithAttributes(
		attribute.String("simulation_run_id", runID), attribute.String("scenario_id", j.ScenarioID)))
	defer span.End()
	key := fmt.Sprintf("sim-%s-%d", runID[:8], j.N)
	body, _ := json.Marshal(map[string]any{
		"source_account_id": j.Account.AccountID, "destination_pix_key": j.PixKey, "amount_cents": j.AmountCents,
		"device_id": j.DeviceID, "geo": map[string]float64{"lat": j.Geo[0], "lon": j.Geo[1]},
		"simulation_run_id": runID, "scenario_id": j.ScenarioID, "simulated_at": j.SimulatedAt.UTC(),
	})
	line := &LogLine{RunID: runID, ScenarioID: j.ScenarioID, Label: j.Label, Segment: j.Account.Segment,
		AccountID: j.Account.AccountID, AmountCents: j.AmountCents, TraceID: otelx.TraceID(ctx), SentAt: time.Now().UTC(),
		SimulatedAt: j.SimulatedAt.UTC(), IdempotencyKey: key, Reasons: json.RawMessage("[]"), RulesHit: json.RawMessage("[]")}
	if j.InstanceID != "" {
		line.InstanceID = &j.InstanceID
	}
	line.JaegerURL = s.JaegerURL + "/trace/" + line.TraceID
	var resp *http.Response
	var err error
	start := time.Now()
	for attempt := 1; attempt <= 3; attempt++ {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, s.CoreURL+"/pix/transfers", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", key)
		resp, err = s.HTTP.Do(req)
		if err == nil && resp.StatusCode != http.StatusConflict && resp.StatusCode < 500 {
			break
		}
		if resp != nil {
			resp.Body.Close()
			resp = nil
		}
		if ctx.Err() != nil {
			break
		}
		time.Sleep(time.Duration(attempt) * 300 * time.Millisecond)
	}
	line.LatencyMs = float64(time.Since(start).Microseconds()) / 1000
	if err != nil || resp == nil {
		msg := "sem resposta do core"
		if err != nil {
			msg = err.Error()
		}
		line.Error = &msg
		span.RecordError(fmt.Errorf("%s", msg))
		return line, nil
	}
	defer resp.Body.Close()
	line.HTTPStatus = resp.StatusCode
	raw, _ := io.ReadAll(resp.Body)
	var ct coreTransfer
	_ = json.Unmarshal(raw, &ct)
	if resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(raw))
		if ct.Error != nil {
			msg = *ct.Error
		}
		line.Error = &msg
		return line, nil
	}
	line.apply(ct)
	span.SetAttributes(attribute.String("decision", deref(line.Decision)))
	return line, nil
}

// StepUp responde ao step-up no core.
func (s *Sender) StepUp(ctx context.Context, line *LogLine, response string) error {
	ctx, span := tracer.Start(ctx, "simulator.step_up", trace.WithAttributes(
		attribute.String("simulation_run_id", line.RunID), attribute.String("transfer_id", deref(line.TransferID))))
	defer span.End()
	body, _ := json.Marshal(map[string]string{"response": response})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, s.CoreURL+"/pix/transfers/"+deref(line.TransferID)+"/step-up", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("step-up: %d %s", resp.StatusCode, raw)
	}
	var ct coreTransfer
	if err := json.Unmarshal(raw, &ct); err != nil {
		return err
	}
	line.apply(ct)
	return nil
}

func (l *LogLine) apply(ct coreTransfer) {
	if ct.TransferID != nil {
		l.TransferID = ct.TransferID
	}
	l.CoreStatus, l.Decision, l.Score, l.ModelVersion = ct.Status, ct.Decision, ct.Score, ct.ModelVersion
	l.FraudLatencyMs, l.StepUpResult = ct.FraudLatencyMs, ct.StepUpResult
	if len(ct.Reasons) > 0 {
		l.Reasons = ct.Reasons
	}
	if len(ct.RulesHit) > 0 {
		l.RulesHit = ct.RulesHit
	}
	d := deref(l.Decision)
	l.CaseExpected = d == "APPROVED_FLAGGED" || d == "STEP_UP" || d == "BLOCKED"
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// Execute roda a execução até o fim: gerador -> limitador de TPS -> workers.
func (a *App) Execute(ctx context.Context, run *Run, gen *Generator) {
	defer close(run.done)
	limiter := rate.NewLimiter(rate.Limit(run.Req.TPS), max(1, int(run.Req.TPS/10)))
	jobs := make(chan Job, 64)
	var wg sync.WaitGroup
	workers := min(64, max(4, int(run.Req.TPS*0.2)))
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				a.handle(ctx, run, j)
			}
		}()
	}
	var deadline time.Time
	if run.Req.DurationS != nil {
		deadline = time.Now().Add(time.Duration(*run.Req.DurationS) * time.Second)
	}
	total := 0
	if run.Req.TotalTransfers != nil {
		total = *run.Req.TotalTransfers
	}
	finished := true
loop:
	for {
		if total > 0 && int(run.sent.Load()) >= total {
			break
		}
		if !deadline.IsZero() && time.Now().After(deadline) {
			break
		}
		for run.paused.Load() {
			select {
			case <-ctx.Done():
				finished = false
				break loop
			case <-run.resume:
			case <-time.After(time.Second):
			}
		}
		j, ok := gen.Next()
		if !ok {
			break
		}
		if err := limiter.Wait(ctx); err != nil {
			finished = false
			break
		}
		run.sent.Add(1)
		select {
		case jobs <- j:
		case <-ctx.Done():
			finished = false
			break loop
		}
	}
	close(jobs)
	wg.Wait()
	run.mu.Lock()
	stopped := run.stopped
	run.mu.Unlock()
	status := "completed"
	if stopped || !finished {
		status = "stopped"
	}
	a.finishRun(context.WithoutCancel(ctx), run, status, nil)
}

func (a *App) handle(ctx context.Context, run *Run, j Job) {
	line, _ := a.Sender.Send(ctx, run.ID, j)
	line.StepUpMode = run.Req.StepUpMode
	if line.Error == nil {
		run.answered.Add(1)
	} else if line.HTTPStatus == 0 || line.HTTPStatus >= 500 {
		run.errors.Add(1)
	} else {
		run.answered.Add(1) // recusa de negócio do core (saldo, limite): respondida
	}
	if err := a.Store.InsertLine(context.WithoutCancel(ctx), line); err != nil {
		slog.Error("gravar linha do log", "erro", err)
		return
	}
	a.Hub.Publish(run.ID, "transfer", line)
	if deref(line.Decision) == "STEP_UP" && deref(line.CoreStatus) == "PENDING_STEP_UP" && run.Req.StepUpMode == "auto" {
		resp := j.StepUpResponse
		if resp == "timeout" {
			return // o core expira o step-up sozinho (STEP_UP_TTL)
		}
		go func() {
			time.Sleep(300 * time.Millisecond) // o "cliente" demora um pouco para responder
			a.answerStepUp(context.WithoutCancel(ctx), line, resp)
		}()
	}
}

func (a *App) answerStepUp(ctx context.Context, line *LogLine, resp string) error {
	if err := a.Sender.StepUp(ctx, line, resp); err != nil {
		slog.Warn("step-up", "transfer_id", deref(line.TransferID), "erro", err)
		return err
	}
	if err := a.Store.UpdateFinal(ctx, line); err != nil {
		return err
	}
	a.Hub.Publish(line.RunID, "transfer", line)
	return nil
}
