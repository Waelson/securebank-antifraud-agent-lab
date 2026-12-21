package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.opentelemetry.io/otel"

	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/auth"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/httpx"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/kafkax"
)

var (
	tracer = otel.Tracer("simulador")
	uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// App junta as dependências do simulador.
type App struct {
	DB        *pgxpool.Pool
	Store     *Store
	Hub       *Hub
	Sender    *Sender
	Core      *CoreLab
	Producer  *kafkax.Producer
	Scenarios map[string]*Scenario
	Location  *time.Location
	MaxTPS    float64

	mu   sync.Mutex
	runs map[string]*Run
	pop  *Population
	gen  sync.Mutex // serializa a geração de contas
}

func (a *App) Register(mux *http.ServeMux, v *auth.Verifier) {
	op := v.Middleware("operador_simulacao")
	h := func(pattern string, f http.HandlerFunc) { mux.Handle(pattern, op(f)) }
	h("GET /scenarios", a.listScenarios)
	h("GET /accounts", a.listAccounts)
	h("POST /accounts/generate", a.generateAccounts)
	h("GET /runs", a.listRuns)
	h("POST /runs", a.startRun)
	h("GET /runs/{run_id}", a.getRun)
	h("POST /runs/{run_id}/stop", a.stopRun)
	h("POST /runs/{run_id}/pause", a.pauseRun)
	h("POST /runs/{run_id}/resume", a.resumeRun)
	h("DELETE /runs/{run_id}/data", a.discardRun)
	h("GET /runs/{run_id}/stream", a.stream)
	h("GET /runs/{run_id}/transfers", a.listLines)
	h("GET /runs/{run_id}/transfers/{transfer_id}", a.getLine)
	h("POST /runs/{run_id}/transfers/{transfer_id}/step-up", a.manualStepUp)
	h("GET /runs/{run_id}/scoreboard", a.scoreboard)
}

func actor(r *http.Request) (*kafkax.Actor, string) {
	c, _ := auth.FromContext(r.Context())
	t := "human"
	if c.ActorType == "service" {
		t = "service"
	}
	return &kafkax.Actor{Type: t, ID: c.Subject}, c.PreferredUsername
}

func (a *App) population(ctx context.Context) (*Population, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pop != nil {
		return a.pop, nil
	}
	p, err := LoadPopulation(ctx, a.DB)
	if err != nil {
		return nil, err
	}
	a.pop = p
	return p, nil
}

func (a *App) listScenarios(w http.ResponseWriter, _ *http.Request) {
	httpx.JSON(w, http.StatusOK, sortedScenarios(a.Scenarios))
}

func (a *App) listAccounts(w http.ResponseWriter, r *http.Request) {
	p, err := a.population(r.Context())
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	accounts := []SimAccount{}
	totals := map[string]int{"accounts": len(p.Accounts), "mules": len(p.Mules), "flagged_keys": len(p.Flagged), "legit_payees": len(p.Legit)}
	for _, acc := range p.Accounts {
		totals[acc.Segment]++
		totals[acc.Role]++
		if (q.Get("segment") == "" || q.Get("segment") == acc.Segment) && (q.Get("role") == "" || q.Get("role") == acc.Role) && len(accounts) < limit {
			accounts = append(accounts, acc)
		}
	}
	mules := p.Mules
	if len(mules) > 100 {
		mules = mules[:100]
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"accounts": accounts, "mules": mules, "totals": totals})
}

func (a *App) generateAccounts(w http.ResponseWriter, r *http.Request) {
	var g GenerateRequest
	if !httpx.DecodeJSON(w, r, &g, 4<<10) {
		return
	}
	if g.Customers > 5000 || g.Mules > 500 || g.VictimRatio > 1 {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "até 5000 clientes e 500 laranjas por geração")
		return
	}
	if err := a.Generate(r.Context(), g); err != nil {
		httpx.Error(w, http.StatusBadGateway, "core_error", err.Error())
		return
	}
	a.listAccounts(w, r)
}

// Generate cria contas no core e os perfis aqui.
func (a *App) Generate(ctx context.Context, g GenerateRequest) error {
	a.gen.Lock()
	defer a.gen.Unlock()
	accounts, payees := Generate(g, time.Now().UTC())
	if err := CreatePopulation(ctx, a.DB, a.Core, accounts, payees); err != nil {
		return err
	}
	a.mu.Lock()
	a.pop = nil
	a.mu.Unlock()
	slog.Info("contas sintéticas geradas", "clientes", len(accounts), "recebedores", len(payees))
	return nil
}

func (a *App) validate(req *RunRequest) error {
	if req.Mode != "continuous" && req.Mode != "scenarios" {
		return errors.New("mode deve ser continuous ou scenarios")
	}
	if req.TPS == 0 {
		req.TPS = 20
	}
	if req.TPS < 0.1 || req.TPS > a.MaxTPS {
		return fmt.Errorf("tps entre 0.1 e %.0f", a.MaxTPS)
	}
	if req.StepUpMode == "" {
		req.StepUpMode = "auto"
	}
	if req.StepUpMode != "auto" && req.StepUpMode != "manual" {
		return errors.New("step_up_mode deve ser auto ou manual")
	}
	if req.Seed == 0 {
		req.Seed = time.Now().UnixNano() % 1_000_000_007
	}
	if req.TotalTransfers != nil && (*req.TotalTransfers < 1 || *req.TotalTransfers > 200_000) {
		return errors.New("total_transfers entre 1 e 200000")
	}
	if req.DurationS != nil && (*req.DurationS < 1 || *req.DurationS > 86_400) {
		return errors.New("duration_s entre 1 e 86400")
	}
	if req.FraudRatio == nil {
		r := 0.03
		req.FraudRatio = &r
	}
	if *req.FraudRatio < 0 || *req.FraudRatio > 1 {
		return errors.New("fraud_ratio entre 0 e 1")
	}
	if req.InstancesPerScenario < 0 || req.InstancesPerScenario > 1000 {
		return errors.New("instances_per_scenario entre 1 e 1000")
	}
	if len(req.ScenarioIDs) == 0 { // nenhum escolhido = catálogo inteiro
		for id := range a.Scenarios {
			req.ScenarioIDs = append(req.ScenarioIDs, id)
		}
		sort.Strings(req.ScenarioIDs)
	}
	for _, id := range req.ScenarioIDs {
		if _, ok := a.Scenarios[id]; !ok {
			return fmt.Errorf("cenário desconhecido: %s", id)
		}
	}
	for _, id := range req.AccountIDs {
		if !uuidRe.MatchString(id) {
			return fmt.Errorf("account_id inválido: %s", id)
		}
	}
	if req.Mode == "scenarios" && len(req.ScenarioIDs) == 0 {
		return errors.New("o modo scenarios exige scenario_ids")
	}
	if req.Mode == "continuous" && len(req.ScenarioIDs) == 0 {
		for _, s := range sortedScenarios(a.Scenarios) {
			req.ScenarioIDs = append(req.ScenarioIDs, s.ID)
		}
	}
	return nil
}

func (a *App) startRun(w http.ResponseWriter, r *http.Request) {
	var req RunRequest
	if !httpx.DecodeJSON(w, r, &req, 64<<10) {
		return
	}
	if err := a.validate(&req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	act, name := actor(r)
	run, err := a.Start(r.Context(), req, act, name)
	if err != nil {
		httpx.Error(w, http.StatusUnprocessableEntity, "cannot_start", err.Error())
		return
	}
	row, err := a.Store.Run(r.Context(), run.ID)
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}
	httpx.JSON(w, http.StatusCreated, row)
}

// Start cria a execução, audita o início e dispara o gerador.
func (a *App) Start(ctx context.Context, req RunRequest, act *kafkax.Actor, name string) (*Run, error) {
	pop, err := a.population(ctx)
	if err != nil {
		return nil, err
	}
	var scen []*Scenario
	for _, id := range req.ScenarioIDs {
		scen = append(scen, a.Scenarios[id])
	}
	start := time.Now().UTC()
	if req.SimulatedStart != nil {
		start = *req.SimulatedStart
	} else if last, err := a.Store.LastSimulatedAt(ctx); err != nil {
		return nil, err
	} else if last.After(start) {
		// O relógio simulado anda mais rápido que o real: sem isso a próxima execução
		// voltaria no tempo, e o feature store (que só olha o passado de cada transação)
		// veria os clientes sem histórico.
		start = last.Add(time.Minute)
	}
	gen, err := NewGenerator(req, scen, pop, a.Location, start)
	if err != nil {
		return nil, err
	}
	id := uuid.NewString()
	if err := a.Store.CreateRun(ctx, id, req, act.ID, name); err != nil {
		return nil, err
	}
	nAccounts := len(gen.accounts)
	if err := a.publish(ctx, "simulation.run_started", id, act, map[string]any{
		"run_id": id, "mode": req.Mode, "tps": req.TPS, "total_transfers": req.TotalTransfers, "duration_s": req.DurationS,
		"fraud_ratio": req.FraudRatio, "seed": req.Seed, "scenario_ids": req.ScenarioIDs, "account_count": nAccounts,
		"step_up_mode": req.StepUpMode,
	}); err != nil {
		msg := "não foi possível auditar o início: " + err.Error()
		_ = a.Store.SetRunStatus(ctx, id, "failed", 0, 0, 0, &msg)
		return nil, errors.New(msg)
	}
	rctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	run := &Run{ID: id, Req: req, CreatedBy: act.ID, cancel: cancel, resume: make(chan struct{}, 1), done: make(chan struct{})}
	a.mu.Lock()
	a.runs[id] = run
	a.mu.Unlock()
	run.actor = act
	go a.Execute(rctx, run, gen)
	go a.tick(rctx, run)
	slog.Info("execução iniciada", "run_id", id, "modo", req.Mode, "tps", req.TPS, "seed", req.Seed, "operador", name)
	return run, nil
}

func (a *App) publish(ctx context.Context, topic, runID string, act *kafkax.Actor, data map[string]any) error {
	ctx, span := tracer.Start(ctx, "simulator."+topic)
	defer span.End()
	env, err := kafkax.NewEnvelope(ctx, topic, "1.0", "simulador", data)
	if err != nil {
		return err
	}
	env.SimulationRunID = &runID
	env.Actor = act
	pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return a.Producer.Publish(pctx, topic, runID, env)
}

// tick grava os contadores e manda o estado da execução pelo SSE a cada segundo.
func (a *App) tick(ctx context.Context, run *Run) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-run.done:
			return
		case <-t.C:
			status := "running"
			if run.paused.Load() {
				status = "paused"
			}
			_ = a.Store.SetRunStatus(context.WithoutCancel(ctx), run.ID, status, run.sent.Load(), run.answered.Load(), run.errors.Load(), nil)
			a.Hub.Publish(run.ID, "run", map[string]any{"run_id": run.ID, "status": status, "sent": run.sent.Load(),
				"answered": run.answered.Load(), "errors": run.errors.Load()})
		}
	}
}

func (a *App) finishRun(ctx context.Context, run *Run, status string, errMsg *string) {
	a.mu.Lock()
	delete(a.runs, run.ID)
	a.mu.Unlock()
	_ = a.Store.SetRunStatus(ctx, run.ID, status, run.sent.Load(), run.answered.Load(), run.errors.Load(), errMsg)
	if err := a.publish(ctx, "simulation.run_finished", run.ID, run.actor, map[string]any{
		"run_id": run.ID, "status": status, "sent": run.sent.Load(), "accepted": run.answered.Load(),
		"rejected_by_core": nil, "errors": run.errors.Load(),
	}); err != nil {
		slog.Error("auditar o fim da execução", "run_id", run.ID, "erro", err)
	}
	a.Hub.Publish(run.ID, "run", map[string]any{"run_id": run.ID, "status": status, "sent": run.sent.Load(),
		"answered": run.answered.Load(), "errors": run.errors.Load()})
	slog.Info("execução encerrada", "run_id", run.ID, "status", status, "enviadas", run.sent.Load())
}

func (a *App) live(id string) *Run {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.runs[id]
}

func runID(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := r.PathValue("run_id")
	if !uuidRe.MatchString(id) {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "run_id deve ser um UUID")
		return "", false
	}
	return id, true
}

func (a *App) getRun(w http.ResponseWriter, r *http.Request) {
	id, ok := runID(w, r)
	if !ok {
		return
	}
	row, err := a.Store.Run(r.Context(), id)
	if errors.Is(err, pgx.ErrNoRows) {
		httpx.Error(w, http.StatusNotFound, "not_found", "execução não encontrada")
		return
	}
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}
	httpx.JSON(w, http.StatusOK, row)
}

func (a *App) listRuns(w http.ResponseWriter, r *http.Request) {
	rows, err := a.Store.Runs(r.Context(), 50)
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}
	httpx.JSON(w, http.StatusOK, rows)
}

func (a *App) control(w http.ResponseWriter, r *http.Request, f func(*Run)) {
	id, ok := runID(w, r)
	if !ok {
		return
	}
	run := a.live(id)
	if run == nil {
		httpx.Error(w, http.StatusConflict, "not_running", "a execução não está em andamento")
		return
	}
	f(run)
	a.getRun(w, r)
}

func (a *App) stopRun(w http.ResponseWriter, r *http.Request) {
	a.control(w, r, func(run *Run) {
		run.Stop()
		<-run.done
	})
}
func (a *App) pauseRun(w http.ResponseWriter, r *http.Request) {
	a.control(w, r, func(run *Run) {
		run.Pause()
		_ = a.Store.SetRunStatus(r.Context(), run.ID, "paused", run.sent.Load(), run.answered.Load(), run.errors.Load(), nil)
	})
}
func (a *App) resumeRun(w http.ResponseWriter, r *http.Request) {
	a.control(w, r, func(run *Run) {
		run.Resume()
		_ = a.Store.SetRunStatus(r.Context(), run.ID, "running", run.sent.Load(), run.answered.Load(), run.errors.Load(), nil)
	})
}

func (a *App) discardRun(w http.ResponseWriter, r *http.Request) {
	id, ok := runID(w, r)
	if !ok {
		return
	}
	if a.live(id) != nil {
		httpx.Error(w, http.StatusConflict, "running", "pare a execução antes de descartar")
		return
	}
	row, err := a.Store.Run(r.Context(), id)
	if err != nil {
		httpx.Error(w, http.StatusNotFound, "not_found", "execução não encontrada")
		return
	}
	n, err := a.Store.Discard(r.Context(), id)
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}
	act, _ := actor(r)
	if err := a.publish(r.Context(), "simulation.run_finished", id, act, map[string]any{
		"run_id": id, "status": "discarded", "sent": row.Sent, "accepted": nil, "rejected_by_core": nil, "errors": nil,
	}); err != nil {
		slog.Error("auditar o descarte", "erro", err)
	}
	slog.Info("execução descartada", "run_id", id, "linhas", n)
	w.WriteHeader(http.StatusNoContent)
}

func (a *App) stream(w http.ResponseWriter, r *http.Request) {
	id, ok := runID(w, r)
	if !ok {
		return
	}
	fl, ok := w.(http.Flusher)
	if !ok {
		httpx.Error(w, http.StatusInternalServerError, "internal", "streaming não suportado")
		return
	}
	ch := a.Hub.Subscribe(id)
	defer a.Hub.Unsubscribe(id, ch)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(": conectado\n\n"))
	fl.Flush()
	ping := time.NewTicker(15 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case msg := <-ch:
			if _, err := w.Write(msg); err != nil {
				return
			}
			fl.Flush()
		case <-ping.C:
			_, _ = w.Write([]byte(": ping\n\n"))
			fl.Flush()
		}
	}
}

func (a *App) listLines(w http.ResponseWriter, r *http.Request) {
	id, ok := runID(w, r)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	before, _ := strconv.ParseInt(r.URL.Query().Get("before_seq"), 10, 64)
	lines, err := a.Store.Lines(r.Context(), id, before, limit)
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}
	for _, l := range lines {
		l.JaegerURL = a.Sender.JaegerURL + "/trace/" + l.TraceID
	}
	httpx.JSON(w, http.StatusOK, lines)
}

func (a *App) getLine(w http.ResponseWriter, r *http.Request) {
	id, ok := runID(w, r)
	if !ok {
		return
	}
	l, err := a.Store.Line(r.Context(), id, r.PathValue("transfer_id"))
	if err != nil {
		httpx.Error(w, http.StatusNotFound, "not_found", "transferência não encontrada nesta execução")
		return
	}
	l.JaegerURL = a.Sender.JaegerURL + "/trace/" + l.TraceID
	httpx.JSON(w, http.StatusOK, l)
}

func (a *App) manualStepUp(w http.ResponseWriter, r *http.Request) {
	id, ok := runID(w, r)
	if !ok {
		return
	}
	var body struct {
		Response string `json:"response"`
	}
	if !httpx.DecodeJSON(w, r, &body, 1<<10) {
		return
	}
	if body.Response != "confirm" && body.Response != "deny" {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "response deve ser confirm ou deny")
		return
	}
	l, err := a.Store.Line(r.Context(), id, r.PathValue("transfer_id"))
	if err != nil {
		httpx.Error(w, http.StatusNotFound, "not_found", "transferência não encontrada nesta execução")
		return
	}
	if deref(l.CoreStatus) != "PENDING_STEP_UP" {
		httpx.Error(w, http.StatusConflict, "not_pending_step_up", "a transferência não está aguardando step-up")
		return
	}
	if err := a.answerStepUp(r.Context(), l, body.Response); err != nil {
		httpx.Error(w, http.StatusBadGateway, "core_error", err.Error())
		return
	}
	l.JaegerURL = a.Sender.JaegerURL + "/trace/" + l.TraceID
	httpx.JSON(w, http.StatusOK, l)
}

func (a *App) scoreboard(w http.ResponseWriter, r *http.Request) {
	id, ok := runID(w, r)
	if !ok {
		return
	}
	sb, err := a.Store.Scoreboard(r.Context(), id)
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}
	httpx.JSON(w, http.StatusOK, sb)
}
