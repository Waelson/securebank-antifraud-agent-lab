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
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/auth"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/httpx"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/kafkax"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/opax"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/outbox"
)

var tracer = otel.Tracer("execucao-med")

var uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Service executa os pedidos de MED.
type Service struct {
	DB       *pgxpool.Pool
	OPA      *opax.Engine
	HTTP     *http.Client // token de serviço servico-med (credencial lida do Vault)
	CasesURL string
	CoreURL  string
	SPIURL   string
	Now      func() time.Time
	// Fase 6: caminho do agente.
	Autonomy        *opax.Engine // med.autonomia
	Counter         Counter      // limite diário (Redis)
	ProposalClients []string     // quem envia propostas do agente (mcp-med)
}

// Result é a resposta do POST /med/requests.
type Result struct {
	MEDRequestID   string   `json:"med_request_id"`
	CaseID         string   `json:"case_id"`
	TransferID     string   `json:"transfer_id"`
	Status         string   `json:"status"` // executed, denied, failed
	Protocol       *string  `json:"protocol"`
	E2EID          *string  `json:"e2e_id"`
	AmountCents    *int64   `json:"amount_cents"`
	Deny           []string `json:"deny"`
	PolicyRevision string   `json:"policy_revision"`
	Error          *string  `json:"error"`
	Replayed       bool     `json:"replayed"`
	// Fase 6: proposta do agente.
	Proposer string         `json:"proposer,omitempty"`
	Autonomy map[string]any `json:"autonomy,omitempty"`
}

func (s *Service) Register(mux *http.ServeMux, v *auth.Verifier) {
	mux.Handle("POST /med/requests", v.Middleware("analista_n2", "supervisor")(http.HandlerFunc(s.request)))
	mux.Handle("GET /med/requests", v.Middleware("analista_n1", "analista_n2", "supervisor", "auditor")(http.HandlerFunc(s.list)))
	if s.Autonomy != nil {
		mux.Handle("POST /med/agent-proposals", v.Middleware()(http.HandlerFunc(s.agentProposal)))
		mux.Handle("GET /med/agent-usage", v.Middleware("analista_n1", "analista_n2", "supervisor", "gestor_risco", "auditor")(http.HandlerFunc(s.agentUsage)))
	}
}

// actor é o "quem" do input do OPA, sempre do token validado (igual à API de casos).
type actor struct {
	ID        string   `json:"id"`
	Roles     []string `json:"roles"`
	ActorType string   `json:"actor_type"`
	MFAAgeS   *int64   `json:"mfa_age_s"`
	Segments  []string `json:"segments"`
}

func actorFrom(c *auth.Claims, now time.Time) actor {
	roles := []string{}
	for _, r := range c.RealmAccess.Roles {
		switch r {
		case "analista_n1", "analista_n2", "supervisor", "gestor_risco", "auditor":
			roles = append(roles, r)
		}
	}
	segs := c.Segments
	if segs == nil {
		segs = []string{}
	}
	return actor{ID: c.Username(), Roles: roles, ActorType: c.ActorType, MFAAgeS: c.MFAAge(now), Segments: segs}
}

func (a actor) person() map[string]any {
	return map[string]any{"id": a.ID, "roles": a.Roles, "mfa_age_s": a.MFAAgeS}
}

type caseFacts struct {
	Case struct {
		CaseID     string `json:"case_id"`
		TransferID string `json:"transfer_id"`
	} `json:"case"`
	Facts map[string]any `json:"facts"`
}

type transfer struct {
	TransferID       string  `json:"transfer_id"`
	Status           string  `json:"status"`
	AmountCents      int64   `json:"amount_cents"`
	Segment          string  `json:"segment"`
	SettlementStatus *string `json:"settlement_status"`
	E2EID            *string `json:"e2e_id"`
}

func (s *Service) getJSON(ctx context.Context, url string, out any) error {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	resp, err := s.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return fmt.Errorf("GET %s: %d %s", url, resp.StatusCode, raw)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Service) request(w http.ResponseWriter, r *http.Request) {
	var body struct {
		CaseID        string  `json:"case_id"`
		Justification string  `json:"justification"`
		Typology      *string `json:"typology"`
	}
	if !httpx.DecodeJSON(w, r, &body, 8<<10) {
		return
	}
	if !uuidRe.MatchString(body.CaseID) {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "case_id deve ser um UUID")
		return
	}
	ctx := r.Context()
	trace.SpanFromContext(ctx).SetAttributes(attribute.String("case_id", body.CaseID))
	cl, _ := auth.FromContext(ctx)
	who := actorFrom(cl, s.now())

	// Idempotência: um MED executado por caso.
	if prev, err := s.executed(ctx, body.CaseID); err == nil {
		prev.Replayed = true
		httpx.JSON(w, http.StatusOK, prev)
		return
	}

	// 1. Fatos das fontes oficiais. O pedido só traz o case_id e a justificativa.
	fctx, span := tracer.Start(ctx, "med.facts")
	var cf caseFacts
	err := s.getJSON(fctx, s.CasesURL+"/cases/"+body.CaseID+"/facts", &cf)
	var t transfer
	if err == nil {
		err = s.getJSON(fctx, s.CoreURL+"/pix/transfers/"+cf.Case.TransferID, &t)
	}
	span.End()
	if err != nil {
		httpx.Error(w, http.StatusBadGateway, "facts_unavailable", "não foi possível montar os fatos do caso: "+err.Error())
		return
	}
	facts := cf.Facts
	facts["amount_cents"] = t.AmountCents
	facts["segment"] = t.Segment
	facts["settled"] = t.SettlementStatus != nil && *t.SettlementStatus == "SETTLED" && t.E2EID != nil
	facts["settlement_status"] = t.SettlementStatus
	input := map[string]any{"action": "request_med", "actor": who, "case": facts, "justification": body.Justification}

	// 2. OPA embutido.
	d, _ := s.OPA.Eval(ctx, input)
	res := &Result{MEDRequestID: uuid.NewString(), CaseID: body.CaseID, TransferID: t.TransferID, E2EID: t.E2EID,
		AmountCents: &t.AmountCents, Deny: d.Deny, PolicyRevision: d.Revision}
	if res.Deny == nil {
		res.Deny = []string{}
	}
	if !d.Allow {
		res.Status = "denied"
		if err := s.record(ctx, res, who, input, d, body.Justification, body.Typology); err != nil {
			slog.Error("registrar MED negado", "erro", err)
		}
		httpx.JSON(w, http.StatusForbidden, res)
		return
	}

	// 3. SPI simulado, com a credencial do serviço.
	sctx, span := tracer.Start(ctx, "med.spi")
	protocol, err := s.callSPI(sctx, *t.E2EID, t.AmountCents, body.CaseID)
	span.End()
	if err != nil {
		msg := err.Error()
		res.Status, res.Error = "failed", &msg
		if rerr := s.record(ctx, res, who, input, d, body.Justification, body.Typology); rerr != nil {
			slog.Error("registrar MED falho", "erro", rerr)
		}
		httpx.JSON(w, http.StatusBadGateway, res)
		return
	}
	res.Status, res.Protocol = "executed", &protocol
	if err := s.record(ctx, res, who, input, d, body.Justification, body.Typology); err != nil {
		// O SPI já devolveu o protocolo; uma segunda chamada é idempotente por e2e_id.
		slog.Error("registrar MED executado", "erro", err, "protocolo", protocol)
		httpx.Error(w, http.StatusInternalServerError, "internal", "MED executado no SPI, mas não registrado: tente de novo")
		return
	}
	slog.Info("MED executado", "case_id", body.CaseID, "protocolo", protocol, "por", who.ID, "revisao", d.Revision)
	httpx.JSON(w, http.StatusOK, res)
}

func (s *Service) callSPI(ctx context.Context, e2e string, amount int64, caseID string) (string, error) {
	payload, _ := json.Marshal(map[string]any{"e2e_id": e2e, "amount_cents": amount, "case_id": caseID, "reason": "fraude"})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, s.SPIURL+"/spi/med/requests", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.HTTP.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("SPI recusou o MED: %d %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var out struct {
		Protocol string `json:"protocol"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.Protocol == "" {
		return "", errors.New("SPI respondeu sem protocolo")
	}
	return out.Protocol, nil
}

// recordMeta diz quem propôs o MED: o analista (fase 3) ou o agente (fase 6).
type recordMeta struct {
	proposer  string         // analyst ou agent
	by        string         // requested_by na tabela (usuário ou client)
	person    map[string]any // requested_by no evento
	actor     *kafkax.Actor  // ator do envelope (human ou agent)
	info      map[string]any // med.autonomia: confiança composta, sinais e limites
	outputID  *string        // dossiê que sustentou a proposta do agente
	typology  *string
	agentTypo *string // tipologia como o agente escreveu (fica no input)
}

func analystMeta(who actor, typology *string) recordMeta {
	return recordMeta{proposer: "analyst", by: who.ID, person: who.person(), actor: &kafkax.Actor{Type: "human", ID: who.ID},
		typology: typology}
}

func (s *Service) record(ctx context.Context, res *Result, who actor, input map[string]any, d opax.Decision, justification string, typology *string) error {
	return s.recordAs(ctx, res, analystMeta(who, typology), input, d, justification)
}

func (s *Service) recordAs(ctx context.Context, res *Result, m recordMeta, input map[string]any, d opax.Decision, justification string) error {
	deny := res.Deny
	if deny == nil {
		deny = []string{}
	}
	var info any
	if m.info != nil {
		info = m.info
	}
	return pgx.BeginFunc(ctx, s.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO med_requests (med_request_id, case_id, transfer_id, e2e_id, amount_cents, proposer,
			requested_by, status, protocol, error, policy_revision, deny, input, justification, output_id, policy_info)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`,
			res.MEDRequestID, res.CaseID, res.TransferID, res.E2EID, res.AmountCents, m.proposer, m.by, res.Status, res.Protocol,
			res.Error, d.Revision, deny, input, justification, m.outputID, info); err != nil {
			return err
		}
		var just *string
		if strings.TrimSpace(justification) != "" {
			j := strings.TrimSpace(justification)
			if len(j) > 2000 {
				j = j[:2000]
			}
			just = &j
		}
		var segment any
		if c, ok := input["case"].(map[string]any); ok {
			segment = c["segment"]
		}
		data := map[string]any{
			"med_request_id": res.MEDRequestID, "case_id": res.CaseID, "transfer_id": res.TransferID, "e2e_id": res.E2EID,
			"amount_cents": res.AmountCents, "segment": segment, "proposer": m.proposer,
			"status": res.Status, "protocol": res.Protocol, "error": res.Error,
			"policy":         map[string]any{"package": d.Package, "revision": d.Revision, "allow": d.Allow && len(deny) == 0, "deny": deny},
			"policy_version": d.Revision, "evaluated_by": serviceName, "input": input, "justification": just,
			"typology": m.typology, "requested_by": m.person,
		}
		if m.info != nil {
			data["autonomy"] = m.info
		}
		if m.outputID != nil {
			data["output_id"] = *m.outputID
		}
		env, err := kafkax.NewEnvelope(ctx, "med.requested", "1.0", serviceName, data)
		if err != nil {
			return err
		}
		env.Actor = m.actor
		return outbox.Write(ctx, tx, "med.requested", res.CaseID, env)
	})
}

func (s *Service) executed(ctx context.Context, caseID string) (*Result, error) {
	r := &Result{CaseID: caseID, Deny: []string{}}
	err := s.DB.QueryRow(ctx, `SELECT med_request_id::text, transfer_id::text, status, protocol, e2e_id, amount_cents, policy_revision
		FROM med_requests WHERE case_id=$1 AND status='executed'`, caseID).
		Scan(&r.MEDRequestID, &r.TransferID, &r.Status, &r.Protocol, &r.E2EID, &r.AmountCents, &r.PolicyRevision)
	return r, err
}

func (s *Service) list(w http.ResponseWriter, r *http.Request) {
	caseID := r.URL.Query().Get("case_id")
	if !uuidRe.MatchString(caseID) {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "case_id deve ser um UUID")
		return
	}
	rows, err := s.DB.Query(r.Context(), `SELECT med_request_id::text, transfer_id::text, status, protocol, e2e_id, amount_cents,
		policy_revision, deny, error FROM med_requests WHERE case_id=$1 ORDER BY created_at DESC LIMIT 50`, caseID)
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "internal", "erro interno")
		return
	}
	defer rows.Close()
	out := []Result{}
	for rows.Next() {
		res := Result{CaseID: caseID}
		if err := rows.Scan(&res.MEDRequestID, &res.TransferID, &res.Status, &res.Protocol, &res.E2EID, &res.AmountCents,
			&res.PolicyRevision, &res.Deny, &res.Error); err != nil {
			httpx.Error(w, http.StatusInternalServerError, "internal", "erro interno")
			return
		}
		out = append(out, res)
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"requests": out})
}
