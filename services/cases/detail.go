package main

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/opax"
)

func newUUID() string { return uuid.NewString() }

// MaskKey esconde o meio da chave PIX (minimização, LGPD): o analista vê o bastante para
// reconhecer a chave, e o grafo liga as transferências pelo valor completo no servidor.
func MaskKey(k string) string {
	r := []rune(k)
	if at := strings.IndexRune(k, '@'); at > 0 {
		user := []rune(k[:at])
		keep := min(2, len(user))
		return string(user[:keep]) + "***" + k[at:]
	}
	if len(r) <= 6 {
		return strings.Repeat("*", len(r))
	}
	return string(r[:4]) + strings.Repeat("*", len(r)-8) + string(r[len(r)-4:])
}

// Detail é a tela do caso: contexto, evidências e o que a pessoa pode fazer.
type Detail struct {
	Case           *Case                    `json:"case"`
	Transfer       *TransferView            `json:"transfer"`
	Customer       CustomerView             `json:"customer"`
	Recipient      RecipientView            `json:"recipient"`
	Timeline       []TimelineItem           `json:"timeline"`
	Graph          Graph                    `json:"graph"`
	Similar        []SimilarCase            `json:"similar_cases"`
	Events         []CaseEvent              `json:"events"`
	Actions        map[string]opax.Decision `json:"actions"`
	PolicyRevision string                   `json:"policy_revision"`
}

type TransferView struct {
	TransferID     string          `json:"transfer_id"`
	AmountCents    int64           `json:"amount_cents"`
	RequestedAt    *time.Time      `json:"requested_at"`
	DeviceID       *string         `json:"device_id"`
	Decision       *string         `json:"decision"`
	FinalStatus    *string         `json:"final_status"`
	Score          *float64        `json:"score"`
	ModelVersion   *string         `json:"model_version"`
	PolicyVersion  *string         `json:"fraud_policy_version"`
	Reasons        json.RawMessage `json:"reasons"`
	RulesHit       json.RawMessage `json:"rules_hit"`
	StepUpResult   *string         `json:"step_up_result"`
	TraceID        *string         `json:"trace_id"`
	SimulationRun  *string         `json:"simulation_run_id"`
	DestMasked     *string         `json:"destination_masked"`
	AccountCreated *time.Time      `json:"account_created_at"`
}

type CustomerView struct {
	CustomerID        string     `json:"customer_id"`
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
}

type RecipientView struct {
	KeyMasked       string     `json:"key_masked"`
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
}

type TimelineItem struct {
	TransferID  string    `json:"transfer_id"`
	RequestedAt time.Time `json:"requested_at"`
	AmountCents int64     `json:"amount_cents"`
	Decision    *string   `json:"decision"`
	DestMasked  string    `json:"destination_masked"`
	IsCase      bool      `json:"is_case_transfer"`
}

type GraphNode struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"` // customer, recipient, device
	Label string `json:"label"`
	Role  string `json:"role"` // case, related
	Fraud bool   `json:"fraud"`
}

type GraphEdge struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Kind  string `json:"kind"` // pix, device
	Count int64  `json:"count"`
}

type Graph struct {
	Nodes []GraphNode `json:"nodes"`
	Edges []GraphEdge `json:"edges"`
}

type SimilarCase struct {
	CaseID     string   `json:"case_id"`
	CaseNumber string   `json:"case_number"`
	Link       string   `json:"link"` // mesma chave, mesmo aparelho ou mesmo cliente
	Status     string   `json:"status"`
	Outcome    *string  `json:"outcome"`
	Typology   *string  `json:"typology"`
	Score      *float64 `json:"score"`
	Amount     int64    `json:"amount_cents"`
}

type CaseEvent struct {
	ID        int64           `json:"id"`
	Action    string          `json:"action"`
	Actor     string          `json:"actor"`
	Detail    json.RawMessage `json:"detail"`
	CreatedAt time.Time       `json:"created_at"`
}

func short(id string) string {
	if len(id) >= 8 {
		return id[:8]
	}
	return id
}

// LoadDetail monta a tela do caso a partir da projeção local. As janelas de tempo usam o
// relógio da transação (requested_at), que no simulador é o relógio simulado.
func LoadDetail(ctx context.Context, db *pgxpool.Pool, c *Case) (*Detail, error) {
	d := &Detail{Case: c, Timeline: []TimelineItem{}, Similar: []SimilarCase{}, Events: []CaseEvent{},
		Graph: Graph{Nodes: []GraphNode{}, Edges: []GraphEdge{}}}
	t := &TransferView{TransferID: c.TransferID, AmountCents: c.AmountCents}
	var key *string
	var at *time.Time
	err := db.QueryRow(ctx, `SELECT requested_at, device_id, decision, final_status, score, model_version,
		fraud_policy_version, coalesce(reasons,'[]'), coalesce(rules_hit,'[]'), step_up_result, trace_id, simulation_run_id,
		dest_pix_key, dest_key_type, dest_ispb, dest_holder_type, dest_key_created_at, dest_flagged, account_created_at
		FROM transfers WHERE transfer_id=$1`, c.TransferID).Scan(&t.RequestedAt, &t.DeviceID, &t.Decision, &t.FinalStatus,
		&t.Score, &t.ModelVersion, &t.PolicyVersion, &t.Reasons, &t.RulesHit, &t.StepUpResult, &t.TraceID, &t.SimulationRun,
		&key, &d.Recipient.KeyType, &d.Recipient.ISPB, &d.Recipient.HolderType, &d.Recipient.KeyCreatedAt,
		&d.Recipient.Flagged, &at)
	if err != nil && err != pgx.ErrNoRows {
		return nil, err
	}
	t.AccountCreated = at
	d.Transfer = t
	d.Customer = CustomerView{CustomerID: c.CustomerID, Segment: c.Segment, AccountCreatedAt: at}
	if key != nil {
		m := MaskKey(*key)
		t.DestMasked, d.Recipient.KeyMasked = &m, m
	}
	ref := time.Now()
	if t.RequestedAt != nil {
		ref = *t.RequestedAt
	}
	if d.Recipient.KeyCreatedAt != nil {
		days := ref.Sub(*d.Recipient.KeyCreatedAt).Hours() / 24
		d.Recipient.KeyAgeDays = &days
	}

	// Cliente: histórico antes da transação do caso.
	cu := &d.Customer
	if err := db.QueryRow(ctx, `SELECT count(*) FILTER (WHERE requested_at >= $2::timestamptz - interval '30 days'),
		avg(amount_cents)::float8, count(DISTINCT dest_pix_key), min(requested_at),
		coalesce(bool_or(device_id = $3), false), coalesce(bool_or(dest_pix_key = $4), false)
		FROM transfers WHERE customer_id=$1 AND requested_at < $2 AND transfer_id <> $5`,
		c.CustomerID, ref, t.DeviceID, key, c.TransferID).Scan(&cu.Transfers30d, &cu.AvgAmountCents, &cu.DistinctPayees,
		&cu.FirstSeen, &cu.DeviceSeenBefore, &cu.PayeeSeenBefore); err != nil {
		return nil, err
	}
	_ = db.QueryRow(ctx, `SELECT count(*) FILTER (WHERE status <> 'decided'), count(*) FILTER (WHERE outcome='fraud')
		FROM cases WHERE customer_id=$1 AND case_id <> $2`, c.CustomerID, c.CaseID).Scan(&cu.OtherOpenCases, &cu.ConfirmedFraudOld)

	// Linha do tempo: as últimas 30 transferências do cliente até a do caso.
	rows, err := db.Query(ctx, `SELECT transfer_id::text, requested_at, amount_cents, decision, coalesce(dest_pix_key,'')
		FROM transfers WHERE customer_id=$1 AND requested_at <= $2 ORDER BY requested_at DESC LIMIT 30`, c.CustomerID, ref)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var it TimelineItem
		var k string
		if err := rows.Scan(&it.TransferID, &it.RequestedAt, &it.AmountCents, &it.Decision, &k); err != nil {
			rows.Close()
			return nil, err
		}
		it.DestMasked, it.IsCase = MaskKey(k), it.TransferID == c.TransferID
		d.Timeline = append(d.Timeline, it)
	}
	rows.Close()
	for i, j := 0, len(d.Timeline)-1; i < j; i, j = i+1, j-1 {
		d.Timeline[i], d.Timeline[j] = d.Timeline[j], d.Timeline[i]
	}

	if key != nil {
		re := &d.Recipient
		if err := db.QueryRow(ctx, `SELECT count(*) FILTER (WHERE requested_at > $2::timestamptz - interval '24 hours' AND requested_at <= $2),
			coalesce(sum(amount_cents) FILTER (WHERE requested_at > $2::timestamptz - interval '24 hours' AND requested_at <= $2), 0)::bigint,
			count(DISTINCT customer_id) FROM transfers WHERE dest_pix_key=$1`, *key, ref).
			Scan(&re.Received24h, &re.Received24hSum, &re.DistinctSenders); err != nil {
			return nil, err
		}
		_ = db.QueryRow(ctx, `SELECT count(*) FILTER (WHERE c.status <> 'decided'), count(*) FILTER (WHERE c.outcome='fraud')
			FROM cases c JOIN transfers t USING (transfer_id) WHERE t.dest_pix_key=$1 AND c.case_id <> $2`, *key, c.CaseID).
			Scan(&re.CasesOpen, &re.CasesFraud)
	}

	if err := buildGraph(ctx, db, d, c, key, t.DeviceID); err != nil {
		return nil, err
	}

	// Casos parecidos: mesma chave de destino, mesmo aparelho ou mesmo cliente.
	srows, err := db.Query(ctx, `SELECT c.case_id::text, c.case_seq, CASE WHEN t.dest_pix_key = $2 THEN 'mesma chave de destino'
			WHEN t.device_id = $3 THEN 'mesmo aparelho' ELSE 'mesmo cliente' END,
			c.status, c.outcome, c.typology, c.score, c.amount_cents
		FROM cases c JOIN transfers t USING (transfer_id)
		WHERE c.case_id <> $1 AND (t.dest_pix_key = $2 OR (t.device_id IS NOT NULL AND t.device_id = $3) OR c.customer_id = $4)
		ORDER BY (c.outcome = 'fraud') DESC NULLS LAST, c.opened_at DESC LIMIT 10`, c.CaseID, key, t.DeviceID, c.CustomerID)
	if err != nil {
		return nil, err
	}
	for srows.Next() {
		var s SimilarCase
		var seq int64
		if err := srows.Scan(&s.CaseID, &seq, &s.Link, &s.Status, &s.Outcome, &s.Typology, &s.Score, &s.Amount); err != nil {
			srows.Close()
			return nil, err
		}
		s.CaseNumber = caseNumber(seq)
		d.Similar = append(d.Similar, s)
	}
	srows.Close()

	erows, err := db.Query(ctx, `SELECT id, action, actor, detail, created_at FROM case_events WHERE case_id=$1 ORDER BY id`, c.CaseID)
	if err != nil {
		return nil, err
	}
	for erows.Next() {
		var e CaseEvent
		if err := erows.Scan(&e.ID, &e.Action, &e.Actor, &e.Detail, &e.CreatedAt); err != nil {
			erows.Close()
			return nil, err
		}
		d.Events = append(d.Events, e)
	}
	erows.Close()
	return d, nil
}

// buildGraph liga o cliente do caso ao recebedor, os outros clientes que pagaram o
// mesmo recebedor e os clientes que usaram o mesmo aparelho.
func buildGraph(ctx context.Context, db *pgxpool.Pool, d *Detail, c *Case, key, device *string) error {
	g := &d.Graph
	cust := "c:" + c.CustomerID
	g.Nodes = append(g.Nodes, GraphNode{ID: cust, Kind: "customer", Label: "Cliente " + short(c.CustomerID), Role: "case"})
	if key != nil {
		rec := "r:" + MaskKey(*key)
		g.Nodes = append(g.Nodes, GraphNode{ID: rec, Kind: "recipient", Label: MaskKey(*key), Role: "case",
			Fraud: d.Recipient.CasesFraud > 0})
		rows, err := db.Query(ctx, `SELECT t.customer_id::text, count(*), coalesce(bool_or(c.outcome = 'fraud'), false)
			FROM transfers t LEFT JOIN cases c USING (transfer_id)
			WHERE t.dest_pix_key=$1 AND t.customer_id IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 12`, *key)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id string
			var n int64
			var fraud bool
			if err := rows.Scan(&id, &n, &fraud); err != nil {
				rows.Close()
				return err
			}
			if id != c.CustomerID {
				g.Nodes = append(g.Nodes, GraphNode{ID: "c:" + id, Kind: "customer", Label: "Cliente " + short(id), Role: "related", Fraud: fraud})
			}
			g.Edges = append(g.Edges, GraphEdge{From: "c:" + id, To: rec, Kind: "pix", Count: n})
		}
		rows.Close()
	}
	if device != nil && *device != "" {
		dev := "d:" + *device
		g.Nodes = append(g.Nodes, GraphNode{ID: dev, Kind: "device", Label: "Aparelho " + short(*device), Role: "case"})
		rows, err := db.Query(ctx, `SELECT customer_id::text, count(*) FROM transfers WHERE device_id=$1 AND customer_id IS NOT NULL
			GROUP BY 1 ORDER BY 2 DESC LIMIT 6`, *device)
		if err != nil {
			return err
		}
		have := map[string]bool{}
		for _, n := range g.Nodes {
			have[n.ID] = true
		}
		for rows.Next() {
			var id string
			var n int64
			if err := rows.Scan(&id, &n); err != nil {
				rows.Close()
				return err
			}
			if !have["c:"+id] {
				g.Nodes = append(g.Nodes, GraphNode{ID: "c:" + id, Kind: "customer", Label: "Cliente " + short(id), Role: "related"})
				have["c:"+id] = true
			}
			g.Edges = append(g.Edges, GraphEdge{From: "c:" + id, To: dev, Kind: "device", Count: n})
		}
		rows.Close()
	}
	return nil
}
