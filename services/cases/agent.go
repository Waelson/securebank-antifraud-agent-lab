package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/auth"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/httpx"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/kafkax"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/outbox"
)

// Fase 5: o que os servidores MCP leem do caso e onde o agente anexa o dossiê.
//
//	GET  /cases/{id}/context        contexto completo, sem máscara (só os servidores MCP; eles
//	                                pseudonimizam antes de entregar ao agente)
//	POST /cases/{id}/agent-outputs  dossiê ou resposta do chat (só o mcp-casos)
//	GET  /cases/{id}/agent          saídas do agente para a tela do caso, com a legenda dos
//	                                tokens já mascarada (analistas)

// AgentContext é o caso como os servidores MCP enxergam.
type AgentContext struct {
	Case            *Case          `json:"case"`
	Transfer        *TransferView  `json:"transfer"`
	DestPixKey      *string        `json:"dest_pix_key"`
	Customer        CustomerView   `json:"customer"`
	Recipient       RecipientView  `json:"recipient"`
	Timeline        []ContextItem  `json:"timeline"`
	Similar         []SimilarCase  `json:"similar_cases"`
	RecipientPayers []GraphPeer    `json:"recipient_payers"`
	DevicePeers     []GraphPeer    `json:"device_peers"`
	OutputsSoFar    int64          `json:"agent_outputs"`
	Labels          map[string]any `json:"labels"`
}

type ContextItem struct {
	TransferID  string    `json:"transfer_id"`
	RequestedAt time.Time `json:"requested_at"`
	AmountCents int64     `json:"amount_cents"`
	Decision    *string   `json:"decision"`
	DestPixKey  string    `json:"dest_pix_key"`
	IsCase      bool      `json:"is_case_transfer"`
}

type GraphPeer struct {
	CustomerID string `json:"customer_id"`
	Transfers  int64  `json:"transfers"`
	Fraud      bool   `json:"fraud"`
}

func (a *API) registerAgent(mux *http.ServeMux, v *auth.Verifier) {
	mux.Handle("GET /cases/{id}/context", v.Middleware()(a.withCase(a.context)))
	mux.Handle("POST /cases/{id}/agent-outputs", v.Middleware()(a.withCase(a.attachOutput)))
	read := v.Middleware("analista_n1", "analista_n2", "supervisor", "gestor_risco", "auditor")
	mux.Handle("GET /cases/{id}/agent", read(a.withCase(a.agentOutputs)))
}

func (a *API) serviceOnly(w http.ResponseWriter, r *http.Request, clients []string, what string) bool {
	cl, _ := auth.FromContext(r.Context())
	if !slices.Contains(clients, cl.AuthorizedParty) {
		httpx.Error(w, http.StatusForbidden, "forbidden", what)
		return false
	}
	return true
}

func (a *API) context(w http.ResponseWriter, r *http.Request, id string) {
	if !a.serviceOnly(w, r, a.ContextClients, "só os servidores MCP leem o contexto do caso") {
		return
	}
	c, err := loadCase(r.Context(), a.DB, id, false)
	if err != nil {
		internal(w, err)
		return
	}
	out, err := LoadContext(r.Context(), a.DB, c)
	if err != nil {
		internal(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, out)
}

// LoadContext reaproveita a tela do caso e acrescenta os valores sem máscara.
func LoadContext(ctx context.Context, db *pgxpool.Pool, c *Case) (*AgentContext, error) {
	d, err := LoadDetail(ctx, db, c)
	if err != nil {
		return nil, err
	}
	out := &AgentContext{Case: c, Transfer: d.Transfer, Customer: d.Customer, Recipient: d.Recipient, Similar: d.Similar,
		Timeline: []ContextItem{}, RecipientPayers: []GraphPeer{}, DevicePeers: []GraphPeer{}, Labels: map[string]any{}}
	var key *string
	ref := c.OpenedAt
	if err := db.QueryRow(ctx, `SELECT dest_pix_key, coalesce(requested_at, $2) FROM transfers WHERE transfer_id=$1`,
		c.TransferID, c.OpenedAt).Scan(&key, &ref); err != nil && err != pgx.ErrNoRows {
		return nil, err
	}
	out.DestPixKey = key
	rows, err := db.Query(ctx, `SELECT transfer_id::text, requested_at, amount_cents, decision, coalesce(dest_pix_key,'')
		FROM transfers WHERE customer_id=$1 AND requested_at <= $2 ORDER BY requested_at DESC LIMIT 30`, c.CustomerID, ref)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var it ContextItem
		if err := rows.Scan(&it.TransferID, &it.RequestedAt, &it.AmountCents, &it.Decision, &it.DestPixKey); err != nil {
			rows.Close()
			return nil, err
		}
		it.IsCase = it.TransferID == c.TransferID
		out.Timeline = append(out.Timeline, it)
	}
	rows.Close()
	if key != nil {
		prow, err := db.Query(ctx, `SELECT t.customer_id::text, count(*), coalesce(bool_or(cs.outcome = 'fraud'), false)
			FROM transfers t LEFT JOIN cases cs USING (transfer_id)
			WHERE t.dest_pix_key=$1 AND t.customer_id IS NOT NULL AND t.customer_id <> $2 GROUP BY 1 ORDER BY 2 DESC LIMIT 12`, *key, c.CustomerID)
		if err != nil {
			return nil, err
		}
		for prow.Next() {
			var p GraphPeer
			if err := prow.Scan(&p.CustomerID, &p.Transfers, &p.Fraud); err != nil {
				prow.Close()
				return nil, err
			}
			out.RecipientPayers = append(out.RecipientPayers, p)
		}
		prow.Close()
	}
	if dev := d.Transfer.DeviceID; dev != nil && *dev != "" {
		drow, err := db.Query(ctx, `SELECT customer_id::text, count(*) FROM transfers WHERE device_id=$1 AND customer_id IS NOT NULL
			AND customer_id <> $2 GROUP BY 1 ORDER BY 2 DESC LIMIT 6`, *dev, c.CustomerID)
		if err != nil {
			return nil, err
		}
		for drow.Next() {
			var p GraphPeer
			if err := drow.Scan(&p.CustomerID, &p.Transfers); err != nil {
				drow.Close()
				return nil, err
			}
			out.DevicePeers = append(out.DevicePeers, p)
		}
		drow.Close()
	}
	_ = db.QueryRow(ctx, `SELECT count(*) FROM agent_outputs WHERE case_id=$1`, c.CaseID).Scan(&out.OutputsSoFar)
	return out, nil
}

// AgentOutput é um dossiê ou uma resposta do chat.
type AgentOutput struct {
	OutputID         string          `json:"output_id"`
	Kind             string          `json:"kind"`
	Status           string          `json:"status"`
	Question         *string         `json:"question"`
	Content          json.RawMessage `json:"content"`
	ToolCalls        json.RawMessage `json:"tool_calls"`
	CitationsTotal   int             `json:"citations_total"`
	CitationsInvalid int             `json:"citations_invalid"`
	Recommendation   *string         `json:"recommendation"`
	Confidence       *float64        `json:"confidence"`
	AgentVersion     string          `json:"agent_version"`
	PromptVersion    *string         `json:"prompt_version"`
	Model            *string         `json:"model"`
	ActorClient      string          `json:"actor_client"`
	OnBehalfOf       *string         `json:"on_behalf_of"`
	TraceID          *string         `json:"trace_id"`
	CreatedAt        time.Time       `json:"created_at"`
}

var (
	recommendations = []string{"provavel_fraude", "provavel_legitimo", "inconclusivo"}
	agentClients    = []string{"agente-assistente", "agente-investigador", "agente-autonomo"}
	versionRe       = regexp.MustCompile(`^[A-Za-z0-9._:\-]{1,64}$`)
)

func (a *API) attachOutput(w http.ResponseWriter, r *http.Request, id string) {
	if !a.serviceOnly(w, r, a.OutputClients, "só o mcp-casos anexa saídas do agente") {
		return
	}
	var o AgentOutput
	if !httpx.DecodeJSON(w, r, &o, 512<<10) {
		return
	}
	switch {
	case o.Kind != "dossier" && o.Kind != "chat":
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "kind deve ser dossier ou chat")
		return
	case o.Status != "complete" && o.Status != "incomplete":
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "status deve ser complete ou incomplete")
		return
	case !slices.Contains(agentClients, o.ActorClient):
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "actor_client deve ser um client do agente")
		return
	case !versionRe.MatchString(o.AgentVersion):
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "agent_version inválida")
		return
	case o.Recommendation != nil && !slices.Contains(recommendations, *o.Recommendation):
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "recommendation inválida")
		return
	case o.Confidence != nil && (*o.Confidence < 0 || *o.Confidence > 1):
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "confidence entre 0 e 1")
		return
	case len(o.Content) == 0 || !json.Valid(o.Content) || o.Content[0] != '{':
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "content deve ser um objeto JSON")
		return
	case o.Question != nil && len(*o.Question) > 4000:
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "question com até 4000 caracteres")
		return
	}
	if len(o.ToolCalls) == 0 {
		o.ToolCalls = json.RawMessage("[]")
	}
	c, err := loadCase(r.Context(), a.DB, id, false)
	if err != nil {
		internal(w, err)
		return
	}
	actorType := "agent"
	if o.OnBehalfOf != nil && *o.OnBehalfOf != "" {
		actorType = "agent_on_behalf_of_human"
	}
	var tc []any
	_ = json.Unmarshal(o.ToolCalls, &tc)
	err = pgx.BeginFunc(r.Context(), a.DB, func(tx pgx.Tx) error {
		if err := tx.QueryRow(r.Context(), `INSERT INTO agent_outputs (case_id, kind, status, question, content, tool_calls,
			citations_total, citations_invalid, recommendation, confidence, agent_version, prompt_version, model, actor_client,
			on_behalf_of, trace_id) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16) RETURNING output_id::text, created_at`,
			id, o.Kind, o.Status, o.Question, o.Content, o.ToolCalls, o.CitationsTotal, o.CitationsInvalid, o.Recommendation,
			o.Confidence, o.AgentVersion, o.PromptVersion, o.Model, o.ActorClient, o.OnBehalfOf, c.TraceID).
			Scan(&o.OutputID, &o.CreatedAt); err != nil {
			return err
		}
		actor := o.ActorClient
		if actorType == "agent_on_behalf_of_human" {
			actor = o.ActorClient + " (em nome de " + *o.OnBehalfOf + ")"
		}
		if o.Kind == "dossier" && slices.Contains(workerClients, o.ActorClient) {
			if err := finishInvestigation(r.Context(), tx, id, o.AgentVersion, o.OutputID); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(r.Context(), `INSERT INTO case_events (case_id, action, actor, detail) VALUES ($1,'agent_output',$2,$3)`,
			id, actor, map[string]any{"output_id": o.OutputID, "kind": o.Kind, "status": o.Status, "recommendation": o.Recommendation,
				"agent_version": o.AgentVersion}); err != nil {
			return err
		}
		env, err := kafkax.NewEnvelope(r.Context(), "agent.action", "1.0", serviceName, map[string]any{
			"action": "output_attached", "case_id": id, "case_number": c.CaseNumber, "actor_client": o.ActorClient,
			"on_behalf_of": o.OnBehalfOf, "agent_version": o.AgentVersion, "prompt_version": o.PromptVersion,
			"output": map[string]any{"output_id": o.OutputID, "kind": o.Kind, "status": o.Status,
				"recommendation": o.Recommendation, "confidence": o.Confidence, "citations_total": o.CitationsTotal,
				"citations_invalid": o.CitationsInvalid, "tool_calls": len(tc), "model": o.Model},
		})
		if err != nil {
			return err
		}
		// Sempre o trace da transação do caso: junta Jaeger, Langfuse e auditoria.
		if c.TraceID != nil && *c.TraceID != "" {
			env.TraceID = *c.TraceID
		}
		v := o.AgentVersion
		env.Actor = &kafkax.Actor{Type: actorType, ID: o.ActorClient, ActingFor: o.OnBehalfOf, Version: &v}
		return outbox.Write(r.Context(), tx, "agent.action", id, env)
	})
	if err != nil {
		internal(w, err)
		return
	}
	httpx.JSON(w, http.StatusCreated, map[string]any{"output_id": o.OutputID, "created_at": o.CreatedAt})
}

var tokenRe = regexp.MustCompile(`\b(CLI|CTA|CHV|APA|TRF|NOM|CPF)_[a-z2-7]{10}\b`)

func (a *API) agentOutputs(w http.ResponseWriter, r *http.Request, id string) {
	rows, err := a.DB.Query(r.Context(), `SELECT output_id::text, kind, status, question, content, tool_calls, citations_total,
		citations_invalid, recommendation, confidence, agent_version, prompt_version, model, actor_client, on_behalf_of, trace_id,
		created_at FROM agent_outputs WHERE case_id=$1 ORDER BY created_at DESC LIMIT 30`, id)
	if err != nil {
		internal(w, err)
		return
	}
	defer rows.Close()
	outs := []AgentOutput{}
	seen := map[string]bool{}
	tokens := []string{}
	for rows.Next() {
		var o AgentOutput
		if err := rows.Scan(&o.OutputID, &o.Kind, &o.Status, &o.Question, &o.Content, &o.ToolCalls, &o.CitationsTotal,
			&o.CitationsInvalid, &o.Recommendation, &o.Confidence, &o.AgentVersion, &o.PromptVersion, &o.Model, &o.ActorClient,
			&o.OnBehalfOf, &o.TraceID, &o.CreatedAt); err != nil {
			internal(w, err)
			return
		}
		for _, raw := range []json.RawMessage{o.Content, o.ToolCalls} {
			for _, t := range tokenRe.FindAllString(string(raw), -1) {
				if !seen[t] {
					seen[t] = true
					tokens = append(tokens, t)
				}
			}
		}
		outs = append(outs, o)
	}
	legend := a.legend(r.Context(), tokens)
	httpx.JSON(w, http.StatusOK, map[string]any{"outputs": outs, "legend": legend})
}

// legend troca os tokens pelo que a tela do caso já mostraria (chave mascarada, cliente e
// aparelho pelo prefixo do ID). Sem o pseudonimizador, a tela mostra os tokens.
func (a *API) legend(ctx context.Context, tokens []string) map[string]string {
	out := map[string]string{}
	if len(tokens) == 0 || a.PseudoURL == "" || a.SvcHTTP == nil {
		return out
	}
	body, _ := json.Marshal(map[string]any{"tokens": tokens})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, a.PseudoURL+"/reidentify", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.SvcHTTP.Do(req)
	if err != nil {
		slog.Warn("pseudonimizador indisponível: legenda vazia", "erro", err)
		return out
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode != http.StatusOK {
		slog.Warn("pseudonimizador recusou a legenda", "status", resp.StatusCode, "corpo", string(raw))
		return out
	}
	var res struct {
		Values map[string]struct {
			Kind  string `json:"kind"`
			Value string `json:"value"`
		} `json:"values"`
	}
	_ = json.Unmarshal(raw, &res)
	for tok, v := range res.Values {
		out[tok] = display(v.Kind, v.Value)
	}
	return out
}

func display(kind, value string) string {
	switch kind {
	case "chave_pix":
		return MaskKey(value)
	case "cliente":
		return "Cliente " + short(value)
	case "aparelho":
		return "Aparelho " + short(value)
	case "transferencia":
		return "Transferência " + short(value)
	case "conta":
		return "Conta " + short(value)
	case "nome", "cpf":
		return MaskKey(value)
	}
	return fmt.Sprintf("%s ?", kind)
}
