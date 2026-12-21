package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/auth"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/httpx"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/kafkax"
)

// Fase 6: o caminho do agente.
//
//	POST /med/agent-proposals  só o mcp-med (propose_med). O pedido traz o case_id, o
//	                           output_id do dossiê e a justificativa; o resto vem das
//	                           fontes oficiais (caso, sinais e dossiê na API de casos,
//	                           transferência no core). Avalia med.autonomia, reserva uma
//	                           vaga do limite diário (INCR atômico no Redis) e só então
//	                           chama o SPI. Executado ou negado, tudo vai para med.requested.
//	GET  /med/agent-usage      uso do limite diário e a revisão da política (UI e smoke)

// Counter é o limite diário de MEDs automáticos.
type Counter interface {
	// Reserve ocupa uma vaga se ainda houver; devolve quantas estão ocupadas.
	Reserve(ctx context.Context, limit int64) (used int64, ok bool, err error)
	// Release devolve a vaga (o SPI recusou o MED).
	Release(ctx context.Context) error
	Used(ctx context.Context) (int64, error)
}

// RedisCounter usa INCR: 21 propostas ao mesmo tempo com limite 20 recebem 1..21, e só a
// 21ª devolve a vaga. A chave não tem TTL de propósito: o Redis do laboratório descarta
// chaves com TTL quando enche (volatile-lru), e um contador descartado liberaria o limite.
// Fica uma chave pequena por dia.
type RedisCounter struct {
	R      *redis.Client
	Prefix string
	Loc    *time.Location
	Now    func() time.Time
}

func (c *RedisCounter) key() string {
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	loc := c.Loc
	if loc == nil {
		loc = time.UTC
	}
	return c.Prefix + now().In(loc).Format("2006-01-02")
}

func (c *RedisCounter) Reserve(ctx context.Context, limit int64) (int64, bool, error) {
	k := c.key()
	n, err := c.R.Incr(ctx, k).Result()
	if err != nil {
		return 0, false, err
	}
	if n > limit {
		if err := c.R.Decr(ctx, k).Err(); err != nil {
			slog.Error("devolver vaga do limite diário", "erro", err)
		}
		return n - 1, false, nil
	}
	return n, true, nil
}

func (c *RedisCounter) Release(ctx context.Context) error { return c.R.Decr(ctx, c.key()).Err() }

func (c *RedisCounter) Used(ctx context.Context) (int64, error) {
	n, err := c.R.Get(ctx, c.key()).Int64()
	if err == redis.Nil {
		return 0, nil
	}
	return n, err
}

type agentActor struct {
	Client        string  `json:"client"`
	ActorType     string  `json:"actor_type"`
	AgentVersion  string  `json:"agent_version"`
	PromptVersion *string `json:"prompt_version"`
}

type agentFacts struct {
	Case struct {
		CaseID     string  `json:"case_id"`
		TransferID string  `json:"transfer_id"`
		Decision   string  `json:"decision"`
		Score      float64 `json:"score"`
		TraceID    *string `json:"trace_id"`
	} `json:"case"`
	Facts    map[string]any `json:"facts"`
	Evidence map[string]any `json:"evidence"`
	Proposal map[string]any `json:"proposal"`
}

func (s *Service) agentProposal(w http.ResponseWriter, r *http.Request) {
	cl, _ := auth.FromContext(r.Context())
	if !slices.Contains(s.ProposalClients, cl.AuthorizedParty) {
		httpx.Error(w, http.StatusForbidden, "forbidden", "só o servidor mcp-med envia propostas do agente")
		return
	}
	var body struct {
		CaseID        string     `json:"case_id"`
		OutputID      string     `json:"output_id"`
		Justification string     `json:"justification"`
		Actor         agentActor `json:"actor"`
	}
	if !httpx.DecodeJSON(w, r, &body, 16<<10) {
		return
	}
	if !uuidRe.MatchString(body.CaseID) || !uuidRe.MatchString(body.OutputID) || body.Actor.Client == "" {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "case_id, output_id (UUID) e actor.client obrigatórios")
		return
	}
	ctx := r.Context()
	trace.SpanFromContext(ctx).SetAttributes(attribute.String("case_id", body.CaseID), attribute.String("agent.client", body.Actor.Client))

	if prev, err := s.executed(ctx, body.CaseID); err == nil {
		prev.Replayed = true
		httpx.JSON(w, http.StatusOK, prev)
		return
	}

	// 1. Fatos das fontes oficiais, inclusive o dossiê gravado (não o que o pedido diz).
	fctx, span := tracer.Start(ctx, "med.facts")
	var af agentFacts
	err := s.getJSON(fctx, s.CasesURL+"/cases/"+body.CaseID+"/facts?output_id="+body.OutputID, &af)
	var t transfer
	if err == nil {
		err = s.getJSON(fctx, s.CoreURL+"/pix/transfers/"+af.Case.TransferID, &t)
	}
	span.End()
	if err != nil {
		httpx.Error(w, http.StatusBadGateway, "facts_unavailable", "não foi possível montar os fatos do caso: "+err.Error())
		return
	}
	facts := af.Facts
	facts["amount_cents"] = t.AmountCents
	facts["segment"] = t.Segment
	facts["settled"] = t.SettlementStatus != nil && *t.SettlementStatus == "SETTLED" && t.E2EID != nil
	facts["settlement_status"] = t.SettlementStatus
	facts["decision"] = af.Case.Decision
	facts["score"] = af.Case.Score
	input := map[string]any{"actor": body.Actor, "proposal": af.Proposal, "case": facts, "evidence": af.Evidence,
		"justification": body.Justification}

	// 2. OPA embutido: med.autonomia.
	d, _ := s.Autonomy.Eval(ctx, input)
	res := &Result{MEDRequestID: uuid.NewString(), CaseID: body.CaseID, TransferID: t.TransferID, E2EID: t.E2EID,
		AmountCents: &t.AmountCents, Deny: append([]string{}, d.Deny...), PolicyRevision: d.Revision, Proposer: "agent",
		Autonomy: d.Info}
	typo, _ := af.Proposal["typology"].(string)
	m := recordMeta{proposer: "agent", by: body.Actor.Client, person: map[string]any{"id": body.Actor.Client, "roles": []string{}},
		actor: &kafkax.Actor{Type: "agent", ID: body.Actor.Client, Version: &body.Actor.AgentVersion}, info: d.Info,
		outputID: &body.OutputID, typology: caseTypology(typo)}
	reply := func() {
		if err := s.recordAs(ctx, res, m, input, d, body.Justification); err != nil {
			slog.Error("registrar proposta do agente", "erro", err, "status", res.Status)
			httpx.Error(w, http.StatusInternalServerError, "internal", "proposta processada, mas não registrada: tente de novo")
			return
		}
		slog.Info("proposta de MED do agente", "case_id", body.CaseID, "status", res.Status, "motivos", res.Deny,
			"confianca_composta", d.Info["confianca_composta"], "revisao", d.Revision)
		httpx.JSON(w, http.StatusOK, res)
	}
	if !d.Allow {
		res.Status = "denied"
		reply()
		return
	}

	// 3. Limite diário: INCR atômico. Sem Redis, nega (falha fechada: o caso fica com o analista).
	limit := int64(math.Round(num(d.Info["limite_diario"])))
	used, ok, err := s.Counter.Reserve(ctx, limit)
	if err != nil {
		res.Status = "denied"
		res.Deny = append(res.Deny, "contador do limite diário indisponível: o caso fica com o analista")
		reply()
		return
	}
	res.Autonomy = withUsage(d.Info, used)
	m.info = res.Autonomy
	if !ok {
		res.Status = "denied"
		res.Deny = append(res.Deny, fmt.Sprintf("limite diário de %d MEDs automáticos atingido", limit))
		reply()
		return
	}

	// 4. SPI simulado, com a credencial do serviço.
	sctx, span := tracer.Start(ctx, "med.spi")
	protocol, err := s.callSPI(sctx, *t.E2EID, t.AmountCents, body.CaseID)
	span.End()
	if err != nil {
		if rerr := s.Counter.Release(ctx); rerr != nil {
			slog.Error("devolver vaga do limite diário", "erro", rerr)
		}
		msg := err.Error()
		res.Status, res.Error = "failed", &msg
		reply()
		return
	}
	res.Status, res.Protocol = "executed", &protocol
	reply()
}

func withUsage(info map[string]any, used int64) map[string]any {
	out := map[string]any{}
	for k, v := range info {
		out[k] = v
	}
	out["uso_diario"] = used
	return out
}

func num(v any) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case json.Number:
		f, _ := x.Float64()
		return f
	case int:
		return float64(x)
	case int64:
		return float64(x)
	}
	return 0
}

// caseTypology traz a tipologia do agente para o vocabulário do MED e dos casos.
func caseTypology(t string) *string {
	switch t {
	case "conta_laranja", "falsa_central", "account_takeover", "falso_parente", "outra":
		return &t
	case "":
		return nil
	}
	o := "outra"
	return &o
}

// agentUsage mostra o uso do limite diário e se a autonomia está ligada.
func (s *Service) agentUsage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d, _ := s.Autonomy.Eval(ctx, map[string]any{})
	used, err := s.Counter.Used(ctx)
	out := map[string]any{"policy_revision": s.Autonomy.Revision(), "used": used, "limit": d.Info["limite_diario"],
		"enabled": !slices.ContainsFunc(d.Deny, func(m string) bool { return strings.Contains(m, "kill switch") }),
		"date":    time.Now().In(s.dayLoc()).Format("2006-01-02")}
	if err != nil {
		out["error"] = "contador indisponível"
	}
	var executed, denied int64
	_ = s.DB.QueryRow(ctx, `SELECT count(*) FILTER (WHERE status='executed'), count(*) FILTER (WHERE status='denied')
		FROM med_requests WHERE proposer='agent' AND created_at >= now() - interval '24 hours'`).Scan(&executed, &denied)
	out["last_24h"] = map[string]int64{"executed": executed, "denied": denied}
	httpx.JSON(w, http.StatusOK, out)
}

func (s *Service) dayLoc() *time.Location {
	if c, ok := s.Counter.(*RedisCounter); ok && c.Loc != nil {
		return c.Loc
	}
	return time.UTC
}
