package main

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/auth"
)

// Case é o caso como a API devolve.
type Case struct {
	CaseID             string     `json:"case_id"`
	CaseNumber         string     `json:"case_number"`
	TransferID         string     `json:"transfer_id"`
	CustomerID         string     `json:"customer_id"`
	Segment            string     `json:"segment"`
	AmountCents        int64      `json:"amount_cents"`
	Decision           string     `json:"decision"`
	FinalStatus        string     `json:"final_status"`
	Score              *float64   `json:"score"`
	ModelVersion       *string    `json:"model_version"`
	FraudPolicyVersion *string    `json:"fraud_policy_version"`
	Priority           float64    `json:"priority"`
	Status             string     `json:"status"`
	Assignee           *string    `json:"assignee"`
	Outcome            *string    `json:"outcome"`
	Typology           *string    `json:"typology"`
	Justification      *string    `json:"justification"`
	DecidedBy          *string    `json:"decided_by"`
	DecidedAt          *time.Time `json:"decided_at"`
	PolicyRevision     *string    `json:"policy_revision"`
	MEDStatus          *string    `json:"med_status"`
	MEDProtocol        *string    `json:"med_protocol"`
	TraceID            *string    `json:"trace_id"`
	// Fase 6: agente autônomo.
	DecidedByAgent     bool            `json:"decided_by_agent"`
	AgentMEDStatus     *string         `json:"agent_med_status"`
	AgentMEDReasons    json.RawMessage `json:"agent_med_reasons"`
	AgentMEDInfo       json.RawMessage `json:"agent_med_info"`
	AgentContestedBy   *string         `json:"agent_contested_by"`
	AgentContestedAt   *time.Time      `json:"agent_contested_at"`
	AgentContestReason *string         `json:"agent_contest_reason"`
	OpenedAt           time.Time       `json:"opened_at"`
	SLADueAt           time.Time       `json:"sla_due_at"`
	UpdatedAt          time.Time       `json:"updated_at"`
}

const caseCols = `case_id::text, case_seq, transfer_id::text, customer_id::text, segment, amount_cents, decision,
	final_status, score, model_version, fraud_policy_version, priority, status, assignee, outcome, typology,
	justification, decided_by, decided_at, policy_revision, med_status, med_protocol, trace_id, decided_by_agent,
	agent_med_status, agent_med_reasons, agent_med_info, agent_contested_by, agent_contested_at, agent_contest_reason,
	opened_at, sla_due_at, updated_at`

// caseFields são os destinos do Scan, na ordem de caseCols.
func caseFields(c *Case, seq *int64) []any {
	return []any{&c.CaseID, seq, &c.TransferID, &c.CustomerID, &c.Segment, &c.AmountCents, &c.Decision,
		&c.FinalStatus, &c.Score, &c.ModelVersion, &c.FraudPolicyVersion, &c.Priority, &c.Status, &c.Assignee,
		&c.Outcome, &c.Typology, &c.Justification, &c.DecidedBy, &c.DecidedAt, &c.PolicyRevision, &c.MEDStatus,
		&c.MEDProtocol, &c.TraceID, &c.DecidedByAgent, &c.AgentMEDStatus, &c.AgentMEDReasons, &c.AgentMEDInfo,
		&c.AgentContestedBy, &c.AgentContestedAt, &c.AgentContestReason, &c.OpenedAt, &c.SLADueAt, &c.UpdatedAt}
}

func scanCase(row pgx.Row) (*Case, error) {
	var c Case
	var seq int64
	err := row.Scan(caseFields(&c, &seq)...)
	c.CaseNumber = caseNumber(seq)
	return &c, err
}

type querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func loadCase(ctx context.Context, q querier, id string, forUpdate bool) (*Case, error) {
	sql := `SELECT ` + caseCols + ` FROM cases WHERE case_id = $1`
	if forUpdate {
		sql += ` FOR UPDATE`
	}
	return scanCase(q.QueryRow(ctx, sql, id))
}

// Actor é o "quem" do input do OPA, sempre tirado do token validado.
type Actor struct {
	ID        string   `json:"id"`
	Roles     []string `json:"roles"`
	ActorType string   `json:"actor_type"`
	MFAAgeS   *int64   `json:"mfa_age_s"`
	Segments  []string `json:"segments"`
}

func actorFrom(c *auth.Claims, now time.Time) Actor {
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
	return Actor{ID: c.Username(), Roles: roles, ActorType: c.ActorType, MFAAgeS: c.MFAAge(now), Segments: segs}
}

// Person é o formato de quem agiu nos eventos (decided_by, requested_by, actor).
func (a Actor) Person() map[string]any {
	return map[string]any{"id": a.ID, "roles": a.Roles, "mfa_age_s": a.MFAAgeS}
}

// Facts é o caso como o OPA enxerga: vem da base, nunca do pedido.
func (c *Case) Facts() map[string]any {
	return map[string]any{
		"status": c.Status, "assignee": c.Assignee, "outcome": c.Outcome, "segment": c.Segment,
		"amount_cents": c.AmountCents, "customer_id": c.CustomerID, "final_status": c.FinalStatus,
		// Na API de casos, "liquidada" é a transferência concluída. O serviço do MED confere
		// a liquidação de verdade no core (settlement_status e e2e_id) antes de executar.
		"settled":    c.FinalStatus == "COMPLETED",
		"med_status": c.MEDStatus,
		// Fase 6: contestação do MED executado pelo agente.
		"decided_by_agent": c.DecidedByAgent,
		"agent_contested":  c.AgentContestedBy != nil,
	}
}

// PolicyInput monta o input do pacote analista.acoes.
func PolicyInput(action string, a Actor, c *Case, extra map[string]any) map[string]any {
	in := map[string]any{"action": action, "actor": a, "case": c.Facts()}
	for k, v := range extra {
		in[k] = v
	}
	return in
}

func mustJSON(v any) json.RawMessage {
	raw, _ := json.Marshal(v)
	return raw
}
