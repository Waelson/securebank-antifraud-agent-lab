package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/auth"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/httpx"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/kafkax"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/opax"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/outbox"
)

// API registra as rotas da API de casos.
type API struct {
	DB       *pgxpool.Pool
	OPA      *opax.Engine
	MEDURL   string       // serviço de execução do MED
	AuditURL string       // auditoria central (trilha do caso)
	HTTP     *http.Client // chamadas com o token do analista repassado
	Now      func() time.Time
	// Clients de serviço que podem ler os fatos de um caso (execução do MED).
	FactsClients []string
	// Fase 5: servidores MCP que leem o contexto e o que anexa as saídas do agente.
	ContextClients []string
	OutputClients  []string
	PseudoURL      string       // pseudonimizador (legenda dos tokens na tela do caso)
	SvcHTTP        *http.Client // token de serviço do client casos
}

var uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

var typologies = []string{"conta_laranja", "falsa_central", "account_takeover", "falso_parente", "outra"}

func (a *API) Register(mux *http.ServeMux, v *auth.Verifier) {
	read := v.Middleware("analista_n1", "analista_n2", "supervisor", "gestor_risco", "auditor")
	act := v.Middleware("analista_n1", "analista_n2", "supervisor")
	mux.Handle("GET /cases", read(http.HandlerFunc(a.list)))
	mux.Handle("GET /cases/{id}", read(a.withCase(a.detail)))
	mux.Handle("GET /cases/{id}/audit", read(a.withCase(a.audit)))
	mux.Handle("POST /cases/{id}/assign", act(a.withCase(a.assign)))
	mux.Handle("POST /cases/{id}/escalate", act(a.withCase(a.escalate)))
	mux.Handle("POST /cases/{id}/decision", act(a.withCase(a.decide)))
	mux.Handle("POST /cases/{id}/med", act(a.withCase(a.requestMED)))
	// Fatos do caso para o serviço de execução do MED (token de serviço).
	mux.Handle("GET /cases/{id}/facts", v.Middleware()(a.withCase(a.facts)))
	a.registerAgent(mux, v)
	a.registerAutonomy(mux, v)
}

func (a *API) withCase(h func(w http.ResponseWriter, r *http.Request, id string)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !uuidRe.MatchString(id) {
			httpx.Error(w, http.StatusBadRequest, "invalid_request", "id do caso deve ser um UUID")
			return
		}
		trace.SpanFromContext(r.Context()).SetAttributes(attribute.String("case_id", id))
		h(w, r, id)
	})
}

func (a *API) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func (a *API) actor(r *http.Request) Actor {
	c, _ := auth.FromContext(r.Context())
	return actorFrom(c, a.now())
}

func internal(w http.ResponseWriter, err error) {
	if errors.Is(err, pgx.ErrNoRows) {
		httpx.Error(w, http.StatusNotFound, "not_found", "caso não encontrado")
		return
	}
	slog.Error("erro interno", "erro", err)
	httpx.Error(w, http.StatusInternalServerError, "internal", "erro interno")
}

// ---------------------------------------------------------------- leitura

type listItem struct {
	Case
	DestMasked *string `json:"destination_masked"`
}

func (a *API) list(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	actor := a.actor(r)
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	offset, _ := strconv.Atoi(q.Get("offset"))
	where := []string{}
	args := []any{}
	add := func(cond string, v any) {
		args = append(args, v)
		where = append(where, fmt.Sprintf(cond, len(args)))
	}
	order := "c.priority DESC, c.opened_at"
	switch q.Get("view") {
	case "", "queue":
		where = append(where, "c.status <> 'decided'")
	case "mine":
		where = append(where, "c.status <> 'decided'")
		add("c.assignee = $%d", actor.ID)
	case "unassigned":
		where = append(where, "c.status = 'open'")
	case "escalated":
		where = append(where, "c.status = 'escalated'")
	case "decided":
		where = append(where, "c.status = 'decided'")
		order = "c.decided_at DESC"
	case "all":
		order = "c.opened_at DESC"
	case "agent": // fase 6: casos em que o agente autônomo propôs MED (executado ou negado)
		where = append(where, "c.agent_med_status IS NOT NULL")
		order = "c.updated_at DESC"
	default:
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "view deve ser queue, mine, unassigned, escalated, decided, agent ou all")
		return
	}
	if s := q.Get("segment"); s != "" {
		add("c.segment = $%d", s)
	}
	if d := q.Get("decision"); d != "" {
		add("c.decision = $%d", d)
	}
	if t := q.Get("typology"); t != "" {
		add("c.typology = $%d", t)
	}
	cond := ""
	if len(where) > 0 {
		cond = "WHERE " + strings.Join(where, " AND ")
	}
	args = append(args, limit, offset)
	cols := strings.ReplaceAll(caseCols, "\n\t", " ")
	prefixed := "c." + strings.ReplaceAll(cols, ", ", ", c.")
	rows, err := a.DB.Query(r.Context(), fmt.Sprintf(`SELECT %s, t.dest_pix_key FROM cases c
		LEFT JOIN transfers t USING (transfer_id) %s ORDER BY %s LIMIT $%d OFFSET $%d`,
		prefixed, cond, order, len(args)-1, len(args)), args...)
	if err != nil {
		internal(w, err)
		return
	}
	defer rows.Close()
	items := []listItem{}
	for rows.Next() {
		var it listItem
		var seq int64
		var key *string
		c := &it.Case
		if err := rows.Scan(append(caseFields(c, &seq), &key)...); err != nil {
			internal(w, err)
			return
		}
		c.CaseNumber = caseNumber(seq)
		if key != nil {
			m := MaskKey(*key)
			it.DestMasked = &m
		}
		items = append(items, it)
	}
	counts := map[string]int64{}
	crow, err := a.DB.Query(r.Context(), `SELECT status, count(*) FROM cases GROUP BY status`)
	if err == nil {
		for crow.Next() {
			var s string
			var n int64
			if crow.Scan(&s, &n) == nil {
				counts[s] = n
			}
		}
		crow.Close()
	}
	var mine int64
	_ = a.DB.QueryRow(r.Context(), `SELECT count(*) FROM cases WHERE assignee=$1 AND status <> 'decided'`, actor.ID).Scan(&mine)
	counts["mine"] = mine
	httpx.JSON(w, http.StatusOK, map[string]any{"items": items, "counts": counts, "limit": limit, "offset": offset})
}

func (a *API) detail(w http.ResponseWriter, r *http.Request, id string) {
	c, err := loadCase(r.Context(), a.DB, id, false)
	if err != nil {
		internal(w, err)
		return
	}
	d, err := LoadDetail(r.Context(), a.DB, c)
	if err != nil {
		internal(w, err)
		return
	}
	actor := a.actor(r)
	d.Actions = a.allowedActions(r.Context(), actor, c)
	d.PolicyRevision = a.OPA.Revision()
	httpx.JSON(w, http.StatusOK, d)
}

// allowedActions avalia cada ação para a pessoa logada. A UI usa só para mostrar os
// botões e os motivos; cada POST é avaliado de novo.
func (a *API) allowedActions(ctx context.Context, actor Actor, c *Case) map[string]opax.Decision {
	probe := "justificativa suficientemente longa para a checagem prévia"
	asks := map[string]map[string]any{
		"assign":            {"action": "assign"},
		"decide_legit":      {"action": "decide", "outcome": "legitimate", "justification": probe},
		"decide_fraud":      {"action": "decide", "outcome": "fraud", "justification": probe},
		"escalate":          {"action": "escalate", "justification": probe},
		"request_med":       {"action": "request_med", "justification": probe},
		"reassign_other":    {"action": "reassign", "target_assignee": "outra.pessoa", "justification": probe},
		"contest_agent_med": {"action": "contest_agent_med", "justification": probe},
	}
	out := map[string]opax.Decision{}
	for name, extra := range asks {
		action := extra["action"].(string)
		delete(extra, "action")
		d, _ := a.OPA.Eval(ctx, PolicyInput(action, actor, c, extra))
		if d.Deny == nil {
			d.Deny = []string{}
		}
		out[name] = d
	}
	return out
}

func (a *API) facts(w http.ResponseWriter, r *http.Request, id string) {
	cl, _ := auth.FromContext(r.Context())
	if !slices.Contains(a.FactsClients, cl.AuthorizedParty) {
		httpx.Error(w, http.StatusForbidden, "forbidden", "só o serviço de execução do MED lê os fatos do caso")
		return
	}
	c, err := loadCase(r.Context(), a.DB, id, false)
	if err != nil {
		internal(w, err)
		return
	}
	// Fase 6: os sinais oficiais e, numa proposta do agente, o dossiê gravado que a sustenta.
	ev, err := Evidence(r.Context(), a.DB, c)
	if err != nil {
		internal(w, err)
		return
	}
	out := map[string]any{"case": c, "facts": c.Facts(), "evidence": ev}
	if oid := r.URL.Query().Get("output_id"); oid != "" {
		if !uuidRe.MatchString(oid) {
			httpx.Error(w, http.StatusBadRequest, "invalid_request", "output_id deve ser um UUID")
			return
		}
		p, err := Proposal(r.Context(), a.DB, id, oid)
		if errors.Is(err, pgx.ErrNoRows) {
			httpx.Error(w, http.StatusNotFound, "not_found", "dossiê não encontrado neste caso")
			return
		}
		if err != nil {
			httpx.Error(w, http.StatusUnprocessableEntity, "invalid_request", err.Error())
			return
		}
		out["proposal"] = p
	}
	httpx.JSON(w, http.StatusOK, out)
}

// audit busca a trilha do caso na auditoria central com o token do próprio analista
// (audiência api-auditoria): os eventos do caso (case_id) e os da transferência.
func (a *API) audit(w http.ResponseWriter, r *http.Request, id string) {
	c, err := loadCase(r.Context(), a.DB, id, false)
	if err != nil {
		internal(w, err)
		return
	}
	var all []json.RawMessage
	seen := map[int64]bool{}
	for _, q := range []url.Values{{"case_id": {id}}, {"transfer_id": {c.TransferID}}} {
		q.Set("limit", "300")
		req, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, a.AuditURL+"/audit/records?"+q.Encode(), nil)
		req.Header.Set("Authorization", r.Header.Get("Authorization"))
		resp, err := a.HTTP.Do(req)
		if err != nil {
			httpx.Error(w, http.StatusBadGateway, "audit_unavailable", "auditoria indisponível: "+err.Error())
			return
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(resp.StatusCode)
			_, _ = w.Write(raw)
			return
		}
		var body struct {
			Records []json.RawMessage `json:"records"`
		}
		if err := json.Unmarshal(raw, &body); err != nil {
			internal(w, err)
			return
		}
		for _, rec := range body.Records {
			var k struct {
				Seq int64 `json:"seq"`
			}
			_ = json.Unmarshal(rec, &k)
			if !seen[k.Seq] {
				seen[k.Seq] = true
				all = append(all, rec)
			}
		}
	}
	sort.Slice(all, func(i, j int) bool {
		var a, b struct {
			Seq int64 `json:"seq"`
		}
		_ = json.Unmarshal(all[i], &a)
		_ = json.Unmarshal(all[j], &b)
		return a.Seq < b.Seq
	})
	if all == nil {
		all = []json.RawMessage{}
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"records": all, "count": len(all)})
}

// ---------------------------------------------------------------- ações

type denied struct {
	Error    string   `json:"error"`
	Message  string   `json:"message"`
	Deny     []string `json:"deny"`
	Revision string   `json:"policy_revision"`
}

func policyMap(d opax.Decision) map[string]any {
	deny := d.Deny
	if deny == nil {
		deny = []string{}
	}
	return map[string]any{"package": d.Package, "revision": d.Revision, "allow": d.Allow, "deny": deny}
}

// writeEvent grava o evento na outbox com o ator humano.
func writeEvent(ctx context.Context, tx pgx.Tx, topic, key string, actor Actor, data map[string]any) error {
	env, err := kafkax.NewEnvelope(ctx, topic, "1.0", serviceName, data)
	if err != nil {
		return err
	}
	env.Actor = &kafkax.Actor{Type: "human", ID: actor.ID}
	return outbox.Write(ctx, tx, topic, key, env)
}

// deny registra a negação (case.updated action_denied) numa transação própria e responde 403.
func (a *API) deny(w http.ResponseWriter, ctx context.Context, c *Case, actor Actor, action, justification string, d opax.Decision) {
	err := pgx.BeginFunc(ctx, a.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO case_events (case_id, action, actor, detail) VALUES ($1, 'action_denied', $2, $3)`,
			c.CaseID, actor.ID, map[string]any{"requested_action": action, "deny": d.Deny, "policy_revision": d.Revision}); err != nil {
			return err
		}
		return writeEvent(ctx, tx, "case.updated", c.CaseID, actor, map[string]any{
			"case_id": c.CaseID, "transfer_id": c.TransferID, "action": "action_denied", "requested_action": action,
			"status": c.Status, "assignee": c.Assignee, "justification": nullable(justification), "actor": actor.Person(),
			"policy": policyMap(d), "policy_version": d.Revision,
		})
	})
	if err != nil {
		slog.Error("registrar negação", "erro", err)
	}
	httpx.JSON(w, http.StatusForbidden, denied{Error: "policy_denied", Message: "negado pela política: " + strings.Join(d.Deny, "; "),
		Deny: d.Deny, Revision: d.Revision})
}

func nullable(s string) *string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	s = strings.TrimSpace(s)
	return &s
}

// mutate roda a ação numa transação, com o caso travado: o OPA avalia o estado que vai
// ser alterado, sem corrida com outra pessoa agindo no mesmo caso.
func (a *API) mutate(w http.ResponseWriter, r *http.Request, id, action, justification string, extra map[string]any,
	apply func(ctx context.Context, tx pgx.Tx, c *Case, actor Actor, d opax.Decision) error) {
	ctx := r.Context()
	actor := a.actor(r)
	var deniedBy *opax.Decision
	var before *Case
	err := pgx.BeginFunc(ctx, a.DB, func(tx pgx.Tx) error {
		c, err := loadCase(ctx, tx, id, true)
		if err != nil {
			return err
		}
		before = c
		in := PolicyInput(action, actor, c, extra)
		in["justification"] = justification
		d, err := a.OPA.Eval(ctx, in)
		if err != nil || !d.Allow {
			deniedBy = &d
			return nil
		}
		return apply(ctx, tx, c, actor, d)
	})
	if err != nil {
		internal(w, err)
		return
	}
	if deniedBy != nil {
		a.deny(w, ctx, before, actor, action, justification, *deniedBy)
		return
	}
	a.detail(w, r, id)
}

func (a *API) assign(w http.ResponseWriter, r *http.Request, id string) {
	var body struct {
		Assignee      string `json:"assignee"`
		Justification string `json:"justification"`
	}
	if r.ContentLength != 0 && !httpx.DecodeJSON(w, r, &body, 4<<10) {
		return
	}
	actor := a.actor(r)
	action, target := "assign", actor.ID
	if body.Assignee != "" && body.Assignee != actor.ID {
		action, target = "reassign", body.Assignee
	}
	a.mutate(w, r, id, action, body.Justification, map[string]any{"target_assignee": target},
		func(ctx context.Context, tx pgx.Tx, c *Case, actor Actor, d opax.Decision) error {
			status := "assigned"
			if c.Status == "escalated" {
				status = "escalated"
			}
			if _, err := tx.Exec(ctx, `UPDATE cases SET assignee=$2, status=$3, updated_at=now() WHERE case_id=$1`, c.CaseID, target, status); err != nil {
				return err
			}
			ev := "assigned"
			if action == "reassign" {
				ev = "reassigned"
			}
			if _, err := tx.Exec(ctx, `INSERT INTO case_events (case_id, action, actor, detail) VALUES ($1,$2,$3,$4)`,
				c.CaseID, ev, actor.ID, map[string]any{"assignee": target, "from": c.Assignee, "justification": nullable(body.Justification)}); err != nil {
				return err
			}
			return writeEvent(ctx, tx, "case.updated", c.CaseID, actor, map[string]any{
				"case_id": c.CaseID, "transfer_id": c.TransferID, "action": ev, "requested_action": action, "status": status,
				"assignee": target, "justification": nullable(body.Justification), "actor": actor.Person(),
				"policy": policyMap(d), "policy_version": d.Revision,
			})
		})
}

func (a *API) escalate(w http.ResponseWriter, r *http.Request, id string) {
	var body struct {
		Justification string `json:"justification"`
	}
	if !httpx.DecodeJSON(w, r, &body, 4<<10) {
		return
	}
	a.mutate(w, r, id, "escalate", body.Justification, nil,
		func(ctx context.Context, tx pgx.Tx, c *Case, actor Actor, d opax.Decision) error {
			if _, err := tx.Exec(ctx, `UPDATE cases SET status='escalated', assignee=NULL, updated_at=now() WHERE case_id=$1`, c.CaseID); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO case_events (case_id, action, actor, detail) VALUES ($1,'escalated',$2,$3)`,
				c.CaseID, actor.ID, map[string]any{"justification": body.Justification}); err != nil {
				return err
			}
			return writeEvent(ctx, tx, "case.updated", c.CaseID, actor, map[string]any{
				"case_id": c.CaseID, "transfer_id": c.TransferID, "action": "escalated", "requested_action": "escalate",
				"status": "escalated", "assignee": nil, "justification": nullable(body.Justification), "actor": actor.Person(),
				"policy": policyMap(d), "policy_version": d.Revision,
			})
		})
}

type decisionBody struct {
	Outcome       string  `json:"outcome"`
	Typology      *string `json:"typology"`
	Justification string  `json:"justification"`
}

func validTypology(t *string) bool { return t == nil || slices.Contains(typologies, *t) }

// writeDecided marca o caso como decidido e grava case.decided: o que a auditoria precisa
// para reconstruir a decisão e o rótulo que volta para o treino.
func writeDecided(ctx context.Context, tx pgx.Tx, c *Case, actor Actor, d opax.Decision, outcome string, typology *string,
	justification string, protocol *string) error {
	now := time.Now().UTC()
	if _, err := tx.Exec(ctx, `UPDATE cases SET status='decided', outcome=$2, typology=$3, justification=$4, decided_by=$5,
		decided_at=$6, policy_revision=$7, assignee=coalesce(assignee, $5), updated_at=now() WHERE case_id=$1`,
		c.CaseID, outcome, typology, strings.TrimSpace(justification), actor.ID, now, d.Revision); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO case_events (case_id, action, actor, detail) VALUES ($1,'decided',$2,$3)`,
		c.CaseID, actor.ID, map[string]any{"outcome": outcome, "typology": typology, "justification": justification,
			"policy_revision": d.Revision, "med_protocol": protocol}); err != nil {
		return err
	}
	just := strings.TrimSpace(justification)
	if just == "" {
		just = "(sem justificativa)"
	}
	return writeEvent(ctx, tx, "case.decided", c.CaseID, actor, map[string]any{
		"case_id": c.CaseID, "case_number": c.CaseNumber, "transfer_id": c.TransferID, "customer_id": c.CustomerID,
		"segment": c.Segment, "outcome": outcome, "typology": typology, "justification": just, "decided_by": actor.Person(),
		"amount_cents": c.AmountCents, "score": c.Score, "model_version": c.ModelVersion,
		"fraud_policy_version": c.FraudPolicyVersion, "original_decision": c.Decision, "policy_version": d.Revision,
		"policy": policyMap(d), "med_protocol": protocol, "decided_at": now,
	})
}

func (a *API) decide(w http.ResponseWriter, r *http.Request, id string) {
	var body decisionBody
	if !httpx.DecodeJSON(w, r, &body, 8<<10) {
		return
	}
	if body.Outcome != "fraud" && body.Outcome != "legitimate" {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "outcome deve ser fraud ou legitimate")
		return
	}
	if !validTypology(body.Typology) {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "tipologia desconhecida")
		return
	}
	if body.Outcome == "legitimate" {
		body.Typology = nil
	}
	a.mutate(w, r, id, "decide", body.Justification, map[string]any{"outcome": body.Outcome},
		func(ctx context.Context, tx pgx.Tx, c *Case, actor Actor, d opax.Decision) error {
			return writeDecided(ctx, tx, c, actor, d, body.Outcome, body.Typology, body.Justification, nil)
		})
}

// requestMED: o OPA da API de casos avalia primeiro (e registra a negação); se permitir,
// o serviço de execução do MED recebe o pedido com o token do próprio analista, busca os
// fatos nas fontes oficiais, avalia de novo e só então chama o SPI. O caso só vira
// "decidido como fraude, MED executado" com o protocolo na mão.
func (a *API) requestMED(w http.ResponseWriter, r *http.Request, id string) {
	var body struct {
		Justification string  `json:"justification"`
		Typology      *string `json:"typology"`
	}
	if !httpx.DecodeJSON(w, r, &body, 8<<10) {
		return
	}
	if !validTypology(body.Typology) {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "tipologia desconhecida")
		return
	}
	ctx := r.Context()
	actor := a.actor(r)
	c, err := loadCase(ctx, a.DB, id, false)
	if err != nil {
		internal(w, err)
		return
	}
	d, err := a.OPA.Eval(ctx, PolicyInput("request_med", actor, c, map[string]any{"justification": body.Justification}))
	if err != nil || !d.Allow {
		a.denyMED(w, ctx, c, actor, body.Justification, body.Typology, d)
		return
	}

	payload, _ := json.Marshal(map[string]any{"case_id": id, "justification": body.Justification, "typology": body.Typology})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, a.MEDURL+"/med/requests", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", r.Header.Get("Authorization"))
	resp, err := a.HTTP.Do(req)
	if err != nil {
		httpx.Error(w, http.StatusBadGateway, "med_unavailable", "serviço de execução do MED indisponível: "+err.Error())
		return
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	var res struct {
		Status   string  `json:"status"`
		Protocol *string `json:"protocol"`
	}
	_ = json.Unmarshal(raw, &res)
	if resp.StatusCode != http.StatusOK || res.Status != "executed" || res.Protocol == nil {
		status := "failed"
		if resp.StatusCode == http.StatusForbidden {
			status = "denied" // negado pela política no serviço do MED (motivos no corpo e na auditoria)
		}
		_, _ = a.DB.Exec(ctx, `UPDATE cases SET med_status=$2, updated_at=now() WHERE case_id=$1 AND med_status IS DISTINCT FROM 'executed'`,
			id, status)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(raw)
		return
	}
	err = pgx.BeginFunc(ctx, a.DB, func(tx pgx.Tx) error {
		c, err := loadCase(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE cases SET med_status='executed', med_protocol=$2, updated_at=now() WHERE case_id=$1`,
			id, *res.Protocol); err != nil {
			return err
		}
		if c.Status == "decided" {
			_, err := tx.Exec(ctx, `INSERT INTO case_events (case_id, action, actor, detail) VALUES ($1,'med_executed',$2,$3)`,
				id, actor.ID, map[string]any{"protocol": *res.Protocol})
			return err
		}
		return writeDecided(ctx, tx, c, actor, d, "fraud", body.Typology, body.Justification, res.Protocol)
	})
	if err != nil {
		internal(w, err)
		return
	}
	updated, err := loadCase(ctx, a.DB, id, false)
	if err != nil {
		internal(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"case": updated, "med": json.RawMessage(raw)})
}

// denyMED registra o MED negado já na API de casos (med.requested com status denied).
func (a *API) denyMED(w http.ResponseWriter, ctx context.Context, c *Case, actor Actor, justification string, typology *string, d opax.Decision) {
	err := pgx.BeginFunc(ctx, a.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO case_events (case_id, action, actor, detail) VALUES ($1, 'med_denied', $2, $3)`,
			c.CaseID, actor.ID, map[string]any{"deny": d.Deny, "policy_revision": d.Revision}); err != nil {
			return err
		}
		return writeEvent(ctx, tx, "med.requested", c.CaseID, actor, map[string]any{
			"med_request_id": newUUID(), "case_id": c.CaseID, "transfer_id": c.TransferID, "e2e_id": nil,
			"amount_cents": c.AmountCents, "segment": c.Segment, "proposer": "analyst", "status": "denied", "protocol": nil,
			"error": nil, "policy": policyMap(d), "policy_version": d.Revision, "evaluated_by": serviceName,
			"input": PolicyInput("request_med", actor, c, nil), "justification": nullable(justification), "typology": typology,
			"requested_by": actor.Person(),
		})
	})
	if err != nil {
		slog.Error("registrar MED negado", "erro", err)
	}
	httpx.JSON(w, http.StatusForbidden, denied{Error: "policy_denied", Message: "MED negado pela política: " + strings.Join(d.Deny, "; "),
		Deny: d.Deny, Revision: d.Revision})
}
