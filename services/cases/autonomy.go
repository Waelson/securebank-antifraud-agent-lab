package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/auth"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/httpx"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/kafkax"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/opax"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/outbox"
)

// Fase 6: agente autônomo.
//
//	POST /cases/{id}/investigations  o worker reserva a investigação (case_id + versão do
//	                                 agente): um evento duplicado não gera duas (só mcp-casos)
//	GET  /cases/{id}/facts           + evidence (sinais oficiais) e proposal (?output_id=),
//	                                 para a política med.autonomia (só o serviço do MED)
//	POST /cases/{id}/contest         o analista contesta o MED executado pelo agente
//	GET  /agent-metrics              métricas do agente para a UI (24 h por padrão)
//
// O resultado da proposta chega por med.requested (proposer=agent): executado, o caso é
// decidido pelo agente; negado, o caso segue na fila do analista com o motivo.

// workerClients são os clients do agente que investigam sozinhos (sem analista).
var workerClients = []string{"agente-autonomo"}

func (a *API) registerAutonomy(mux *http.ServeMux, v *auth.Verifier) {
	mux.Handle("POST /cases/{id}/investigations", v.Middleware()(a.withCase(a.claimInvestigation)))
	mux.Handle("POST /cases/{id}/contest", v.Middleware("analista_n2", "supervisor")(a.withCase(a.contest)))
	mux.Handle("GET /agent-metrics", v.Middleware("analista_n1", "analista_n2", "supervisor", "gestor_risco", "auditor")(http.HandlerFunc(a.agentMetrics)))
}

// claimInvestigation: INSERT ... ON CONFLICT. Uma investigação "running" parada há mais de
// 5 min (worker caiu) pode ser retomada; uma "done" nunca é refeita na mesma versão.
func (a *API) claimInvestigation(w http.ResponseWriter, r *http.Request, id string) {
	if !a.serviceOnly(w, r, a.OutputClients, "só o mcp-casos reserva investigações") {
		return
	}
	var body struct {
		AgentVersion string `json:"agent_version"`
		ActorClient  string `json:"actor_client"`
	}
	if !httpx.DecodeJSON(w, r, &body, 4<<10) {
		return
	}
	if !versionRe.MatchString(body.AgentVersion) || !slices.Contains(workerClients, body.ActorClient) {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "agent_version e actor_client (worker do agente) obrigatórios")
		return
	}
	var attempts int
	err := a.DB.QueryRow(r.Context(), `INSERT INTO agent_investigations (case_id, agent_version, actor_client) VALUES ($1,$2,$3)
		ON CONFLICT (case_id, agent_version) DO UPDATE SET attempts = agent_investigations.attempts + 1, started_at = now()
		WHERE agent_investigations.status = 'running' AND agent_investigations.started_at < now() - interval '5 minutes'
		RETURNING attempts`, id, body.AgentVersion, body.ActorClient).Scan(&attempts)
	if errors.Is(err, pgx.ErrNoRows) {
		var status string
		var started time.Time
		_ = a.DB.QueryRow(r.Context(), `SELECT status, started_at FROM agent_investigations WHERE case_id=$1 AND agent_version=$2`,
			id, body.AgentVersion).Scan(&status, &started)
		httpx.JSON(w, http.StatusOK, map[string]any{"claimed": false, "status": status, "started_at": started,
			"reason": "investigação já feita ou em andamento para esta versão do agente"})
		return
	}
	if err != nil {
		// Caso inexistente (FK) ou banco fora.
		var pgErr interface{ SQLState() string }
		if errors.As(err, &pgErr) && pgErr.SQLState() == "23503" {
			httpx.Error(w, http.StatusNotFound, "not_found", "caso não encontrado")
			return
		}
		internal(w, err)
		return
	}
	httpx.JSON(w, http.StatusCreated, map[string]any{"claimed": true, "attempt": attempts})
}

// finishInvestigation marca a investigação como feita quando o dossiê do worker é anexado.
func finishInvestigation(ctx context.Context, tx pgx.Tx, caseID, version, outputID string) error {
	_, err := tx.Exec(ctx, `UPDATE agent_investigations SET status='done', output_id=$3, finished_at=now()
		WHERE case_id=$1 AND agent_version=$2 AND status='running'`, caseID, version, outputID)
	return err
}

// Evidence são os sinais oficiais que a política med.autonomia pondera (fatos da projeção,
// não do agente). Os pagadores do recebedor contam 24 h antes e depois da transferência (até
// agora): no MED, o que aconteceu depois também é evidência (outras vítimas da mesma chave).
func Evidence(ctx context.Context, db *pgxpool.Pool, c *Case) (map[string]any, error) {
	cc, err := LoadContext(ctx, db, c)
	if err != nil {
		return nil, err
	}
	flagged := cc.Recipient.Flagged != nil && *cc.Recipient.Flagged
	var ratio *float64
	if avg := cc.Customer.AvgAmountCents; avg != nil && *avg > 0 {
		v := float64(c.AmountCents) / *avg
		ratio = &v
	}
	senders := cc.Recipient.DistinctSenders
	if cc.DestPixKey != nil && cc.Transfer != nil && cc.Transfer.RequestedAt != nil {
		_ = db.QueryRow(ctx, `SELECT count(DISTINCT customer_id) FROM transfers WHERE dest_pix_key=$1
			AND requested_at > $2::timestamptz - interval '24 hours' AND requested_at < $2::timestamptz + interval '24 hours'`,
			*cc.DestPixKey, *cc.Transfer.RequestedAt).Scan(&senders)
	}
	var stepUp *string
	if cc.Transfer != nil {
		stepUp = cc.Transfer.StepUpResult
	}
	return map[string]any{
		"key_age_days":                   cc.Recipient.KeyAgeDays,
		"dest_flagged":                   flagged,
		"recipient_distinct_senders_24h": senders,
		"recipient_fraud_cases":          cc.Recipient.CasesFraud,
		"payee_seen_before":              cc.Customer.PayeeSeenBefore,
		"device_seen_before":             cc.Customer.DeviceSeenBefore,
		"device_peers":                   len(cc.DevicePeers),
		"amount_vs_avg":                  ratio,
		"step_up_result":                 stepUp,
	}, nil
}

// Proposal é o dossiê gravado que sustenta a proposta de MED (o que o agente afirmou, lido
// da base e não do pedido).
func Proposal(ctx context.Context, db *pgxpool.Pool, caseID, outputID string) (map[string]any, error) {
	var kind, status, client, version string
	var rec, typ *string
	var conf *float64
	var total, invalid int
	err := db.QueryRow(ctx, `SELECT kind, status, recommendation, confidence, citations_total, citations_invalid, actor_client,
		agent_version, content->>'tipologia_provavel' FROM agent_outputs WHERE output_id=$1 AND case_id=$2`, outputID, caseID).
		Scan(&kind, &status, &rec, &conf, &total, &invalid, &client, &version, &typ)
	if err != nil {
		return nil, err
	}
	if kind != "dossier" {
		return nil, fmt.Errorf("a saída %s não é um dossiê", outputID)
	}
	return map[string]any{"output_id": outputID, "status": status, "recommendation": rec, "agent_confidence": conf,
		"typology": typ, "citations_total": total, "citations_invalid": invalid, "actor_client": client,
		"agent_version": version}, nil
}

// ---------------------------------------------------------------- med.requested do agente

type medRequestedData struct {
	MEDRequestID string  `json:"med_request_id"`
	CaseID       string  `json:"case_id"`
	Proposer     string  `json:"proposer"`
	Status       string  `json:"status"`
	Protocol     *string `json:"protocol"`
	Error        *string `json:"error"`
	Typology     *string `json:"typology"`
	Policy       struct {
		Package  string   `json:"package"`
		Revision string   `json:"revision"`
		Allow    bool     `json:"allow"`
		Deny     []string `json:"deny"`
	} `json:"policy"`
	Autonomy      json.RawMessage `json:"autonomy"`
	Justification *string         `json:"justification"`
	RequestedBy   struct {
		ID string `json:"id"`
	} `json:"requested_by"`
}

// agentMED aplica ao caso o resultado de uma proposta do agente.
func (p *Projector) agentMED(ctx context.Context, d medRequestedData, env kafkax.Envelope) error {
	if d.Proposer != "agent" {
		return nil // MED do analista: a própria API de casos já aplicou
	}
	if !uuidRe.MatchString(d.CaseID) {
		return fmt.Errorf("%w: case_id inválido", kafkax.ErrInvalid)
	}
	actorID := d.RequestedBy.ID
	if env.Actor != nil && env.Actor.ID != "" {
		actorID = env.Actor.ID
	}
	info := jsonOr(d.Autonomy, "{}")
	return pgx.BeginFunc(ctx, p.DB, func(tx pgx.Tx) error {
		c, err := loadCase(ctx, tx, d.CaseID, true)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if d.Status != "executed" {
			if c.MEDStatus != nil && *c.MEDStatus == "executed" {
				return nil
			}
			reasons := d.Policy.Deny
			if d.Error != nil {
				reasons = append(reasons, "SPI: "+*d.Error)
			}
			if reasons == nil {
				reasons = []string{}
			}
			if _, err := tx.Exec(ctx, `UPDATE cases SET agent_med_status=$2, agent_med_reasons=$3, agent_med_info=$4, updated_at=now()
				WHERE case_id=$1`, c.CaseID, d.Status, mustJSON(reasons), info); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO case_events (case_id, action, actor, detail) VALUES ($1,'agent_med_denied',$2,$3)`,
				c.CaseID, actorID, map[string]any{"status": d.Status, "deny": reasons, "policy_revision": d.Policy.Revision,
					"med_request_id": d.MEDRequestID, "autonomy": json.RawMessage(info)})
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE cases SET med_status='executed', med_protocol=$2, agent_med_status='executed',
			agent_med_reasons='[]', agent_med_info=$3, updated_at=now() WHERE case_id=$1`, c.CaseID, d.Protocol, info); err != nil {
			return err
		}
		if c.Status == "decided" {
			_, err := tx.Exec(ctx, `INSERT INTO case_events (case_id, action, actor, detail) VALUES ($1,'med_executed',$2,$3)`,
				c.CaseID, actorID, map[string]any{"protocol": d.Protocol, "by_agent": true})
			return err
		}
		just := "MED automático pelo agente (med.autonomia)"
		if d.Justification != nil && strings.TrimSpace(*d.Justification) != "" {
			just += ": " + strings.TrimSpace(*d.Justification)
		}
		if len(just) > 1900 {
			just = just[:1900]
		}
		typ := caseTypology(d.Typology)
		now := time.Now().UTC()
		if _, err := tx.Exec(ctx, `UPDATE cases SET status='decided', outcome='fraud', typology=$2, justification=$3, decided_by=$4,
			decided_at=$5, policy_revision=$6, decided_by_agent=true, updated_at=now() WHERE case_id=$1`,
			c.CaseID, typ, just, actorID, now, d.Policy.Revision); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO case_events (case_id, action, actor, detail) VALUES ($1,'decided',$2,$3)`,
			c.CaseID, actorID, map[string]any{"outcome": "fraud", "typology": typ, "justification": just, "by_agent": true,
				"policy_revision": d.Policy.Revision, "med_protocol": d.Protocol, "autonomy": json.RawMessage(info)}); err != nil {
			return err
		}
		pol := opax.Decision{Package: d.Policy.Package, Revision: d.Policy.Revision, Allow: d.Policy.Allow, Deny: d.Policy.Deny}
		ev, err := kafkax.NewEnvelope(ctx, "case.decided", "1.0", serviceName, map[string]any{
			"case_id": c.CaseID, "case_number": c.CaseNumber, "transfer_id": c.TransferID, "customer_id": c.CustomerID,
			"segment": c.Segment, "outcome": "fraud", "typology": typ, "justification": just,
			"decided_by": map[string]any{"id": actorID, "roles": []string{}}, "decided_by_agent": true,
			"amount_cents": c.AmountCents, "score": c.Score, "model_version": c.ModelVersion,
			"fraud_policy_version": c.FraudPolicyVersion, "original_decision": c.Decision, "policy_version": d.Policy.Revision,
			"policy": policyMap(pol), "med_protocol": d.Protocol, "decided_at": now,
		})
		if err != nil {
			return err
		}
		if c.TraceID != nil && *c.TraceID != "" {
			ev.TraceID = *c.TraceID
		}
		ev.Actor = &kafkax.Actor{Type: "agent", ID: actorID}
		if env.Actor != nil {
			ev.Actor.Version = env.Actor.Version
		}
		return outbox.Write(ctx, tx, "case.decided", c.CaseID, ev)
	})
}

// caseTypology traz a tipologia do agente para o vocabulário dos casos.
func caseTypology(t *string) *string {
	if t == nil {
		return nil
	}
	if slices.Contains(typologies, *t) {
		return t
	}
	o := "outra"
	return &o
}

// ---------------------------------------------------------------- contestação

func (a *API) contest(w http.ResponseWriter, r *http.Request, id string) {
	var body struct {
		Justification string `json:"justification"`
	}
	if !httpx.DecodeJSON(w, r, &body, 8<<10) {
		return
	}
	a.mutate(w, r, id, "contest_agent_med", body.Justification, nil,
		func(ctx context.Context, tx pgx.Tx, c *Case, actor Actor, d opax.Decision) error {
			just := strings.TrimSpace(body.Justification)
			if _, err := tx.Exec(ctx, `UPDATE cases SET agent_contested_by=$2, agent_contested_at=now(), agent_contest_reason=$3,
				updated_at=now() WHERE case_id=$1`, c.CaseID, actor.ID, just); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO case_events (case_id, action, actor, detail) VALUES ($1,'agent_med_contested',$2,$3)`,
				c.CaseID, actor.ID, map[string]any{"justification": just, "med_protocol": c.MEDProtocol, "policy_revision": d.Revision}); err != nil {
				return err
			}
			return writeEvent(ctx, tx, "case.updated", c.CaseID, actor, map[string]any{
				"case_id": c.CaseID, "transfer_id": c.TransferID, "action": "agent_med_contested", "requested_action": nil,
				"status": c.Status, "assignee": c.Assignee, "justification": just, "actor": actor.Person(),
				"policy": policyMap(d), "policy_version": d.Revision,
			})
		})
}

// ---------------------------------------------------------------- métricas

func (a *API) agentMetrics(w http.ResponseWriter, r *http.Request) {
	hours, _ := strconv.Atoi(r.URL.Query().Get("hours"))
	if hours <= 0 || hours > 24*30 {
		hours = 24
	}
	ctx := r.Context()
	since := time.Now().Add(-time.Duration(hours) * time.Hour)
	out := map[string]any{"hours": hours, "since": since}

	inv := map[string]int64{}
	rows, err := a.DB.Query(ctx, `SELECT status, count(*) FROM agent_investigations WHERE started_at >= $1 GROUP BY 1`, since)
	if err != nil {
		internal(w, err)
		return
	}
	for rows.Next() {
		var s string
		var n int64
		if rows.Scan(&s, &n) == nil {
			inv[s] = n
		}
	}
	rows.Close()
	out["investigations"] = inv

	recs := map[string]int64{}
	var avgConf *float64
	var dossiers, incomplete int64
	rows, err = a.DB.Query(ctx, `SELECT coalesce(recommendation, 'nenhuma'), status, count(*), avg(confidence) FROM agent_outputs
		WHERE kind='dossier' AND actor_client = ANY($1) AND created_at >= $2 GROUP BY 1, 2`, workerClients, since)
	if err != nil {
		internal(w, err)
		return
	}
	var confSum float64
	for rows.Next() {
		var rec, st string
		var n int64
		var avg *float64
		if rows.Scan(&rec, &st, &n, &avg) == nil {
			recs[rec] += n
			dossiers += n
			if st == "incomplete" {
				incomplete += n
			}
			if avg != nil {
				confSum += *avg * float64(n)
			}
		}
	}
	rows.Close()
	if dossiers > 0 {
		v := confSum / float64(dossiers)
		avgConf = &v
	}
	out["dossiers"] = map[string]any{"total": dossiers, "incomplete": incomplete, "by_recommendation": recs, "avg_confidence": avgConf}

	var executed, denied, failed, contested int64
	_ = a.DB.QueryRow(ctx, `SELECT count(*) FILTER (WHERE agent_med_status='executed'), count(*) FILTER (WHERE agent_med_status='denied'),
		count(*) FILTER (WHERE agent_med_status='failed'), count(*) FILTER (WHERE agent_contested_by IS NOT NULL)
		FROM cases WHERE agent_med_status IS NOT NULL AND updated_at >= $1`, since).Scan(&executed, &denied, &failed, &contested)
	reasons := []map[string]any{}
	rows, err = a.DB.Query(ctx, `SELECT reason, count(*) FROM cases, jsonb_array_elements_text(agent_med_reasons) AS reason
		WHERE agent_med_status IN ('denied','failed') AND updated_at >= $1 GROUP BY 1 ORDER BY 2 DESC LIMIT 8`, since)
	if err == nil {
		for rows.Next() {
			var s string
			var n int64
			if rows.Scan(&s, &n) == nil {
				reasons = append(reasons, map[string]any{"reason": s, "count": n})
			}
		}
		rows.Close()
	}
	rate := 0.0
	if executed > 0 {
		rate = float64(contested) / float64(executed)
	}
	out["med"] = map[string]any{"executed": executed, "denied": denied, "failed": failed, "contested": contested,
		"contest_rate": rate, "top_deny_reasons": reasons}
	httpx.JSON(w, http.StatusOK, out)
}
