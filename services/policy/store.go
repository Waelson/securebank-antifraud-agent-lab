package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/kafkax"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/outbox"
)

// ConfigVersion é uma linha de config_versions.
type ConfigVersion struct {
	ConfigID      int64           `json:"config_id"`
	Bundle        string          `json:"bundle"`
	Data          json.RawMessage `json:"config"`
	Status        string          `json:"status"`
	BaseConfigID  *int64          `json:"base_config_id"`
	ProposedBy    string          `json:"proposed_by"`
	Justification string          `json:"justification"`
	ApprovedBy    *string         `json:"approved_by"`
	DecisionNote  *string         `json:"decision_note"`
	CreatedAt     time.Time       `json:"created_at"`
	DecidedAt     *time.Time      `json:"decided_at"`
}

// Store guarda as versões.
type Store struct{ db *pgxpool.Pool }

// HTTPError é uma recusa com status e código.
type HTTPError struct {
	Status        int
	Code, Message string
}

func (e *HTTPError) Error() string { return e.Message }

const cols = `config_id, bundle, data, status, base_config_id, proposed_by, justification, approved_by,
	decision_note, created_at, decided_at`

func scan(row pgx.Row) (*ConfigVersion, error) {
	var c ConfigVersion
	err := row.Scan(&c.ConfigID, &c.Bundle, &c.Data, &c.Status, &c.BaseConfigID, &c.ProposedBy, &c.Justification,
		&c.ApprovedBy, &c.DecisionNote, &c.CreatedAt, &c.DecidedAt)
	return &c, err
}

// Active devolve a versão ativa do bundle.
func (s *Store) Active(ctx context.Context, bundle string) (*ConfigVersion, error) {
	return scan(s.db.QueryRow(ctx, `SELECT `+cols+` FROM config_versions WHERE bundle=$1 AND status='active'`, bundle))
}

// List devolve as últimas versões (propostas pendentes primeiro na UI).
func (s *Store) List(ctx context.Context, bundle string, limit int) ([]*ConfigVersion, error) {
	rows, err := s.db.Query(ctx, `SELECT `+cols+` FROM config_versions WHERE bundle=$1 ORDER BY config_id DESC LIMIT $2`, bundle, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*ConfigVersion
	for rows.Next() {
		c, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func changed(ctx context.Context, tx pgx.Tx, c *ConfigVersion, status string, before json.RawMessage, revision string, actor string) error {
	data := map[string]any{"bundle": c.Bundle, "config_id": c.ConfigID, "status": status, "proposed_by": c.ProposedBy,
		"approved_by": c.ApprovedBy, "justification": c.Justification, "decision_note": c.DecisionNote,
		"after": json.RawMessage(c.Data), "before": nil, "revision": nil}
	if before != nil {
		data["before"] = before
	}
	if revision != "" {
		data["revision"] = revision
	}
	env, err := kafkax.NewEnvelope(ctx, "policy.config_changed", "1.0", serviceName, data)
	if err != nil {
		return err
	}
	actorType := "human"
	if actor == "sistema" {
		actorType = "service"
	}
	env.Actor = &kafkax.Actor{Type: actorType, ID: actor}
	return outbox.Write(ctx, tx, "policy.config_changed", c.Bundle, env)
}

// Seed grava a config inicial como ativa se o bundle ainda não tem nenhuma.
func (s *Store) Seed(ctx context.Context, bundle string, data []byte, revision func(int64) string) (bool, error) {
	created := false
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM config_versions WHERE bundle=$1 AND status='active')`, bundle).Scan(&exists); err != nil || exists {
			return err
		}
		c, err := scan(tx.QueryRow(ctx, `INSERT INTO config_versions (bundle, data, status, proposed_by, justification, approved_by, decided_at)
			VALUES ($1, $2, 'active', 'sistema', 'carga inicial do arquivo do Git', 'sistema', now())
			ON CONFLICT DO NOTHING RETURNING `+cols, bundle, data))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil // outra réplica semeou junto
		}
		if err != nil {
			return err
		}
		created = true
		return changed(ctx, tx, c, "approved", nil, revision(c.ConfigID), "sistema")
	})
	return created, err
}

// Propose grava uma proposta pendente.
func (s *Store) Propose(ctx context.Context, bundle string, data []byte, by, justification string) (*ConfigVersion, error) {
	var out *ConfigVersion
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		active, err := scan(tx.QueryRow(ctx, `SELECT `+cols+` FROM config_versions WHERE bundle=$1 AND status='active'`, bundle))
		if err != nil {
			return err
		}
		out, err = scan(tx.QueryRow(ctx, `INSERT INTO config_versions (bundle, data, status, base_config_id, proposed_by, justification)
			VALUES ($1, $2, 'proposed', $3, $4, $5) RETURNING `+cols, bundle, data, active.ConfigID, by, justification))
		if err != nil {
			return err
		}
		return changed(ctx, tx, out, "proposed", active.Data, "", by)
	})
	return out, err
}

// Decide aprova (vira a ativa) ou rejeita uma proposta. Quatro olhos: quem propôs não aprova.
func (s *Store) Decide(ctx context.Context, id int64, approve bool, by, note string, revision func(bundle string, id int64, data []byte) string) (*ConfigVersion, string, error) {
	var out *ConfigVersion
	var rev string
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		p, err := scan(tx.QueryRow(ctx, `SELECT `+cols+` FROM config_versions WHERE config_id=$1 FOR UPDATE`, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return &HTTPError{http.StatusNotFound, "not_found", "proposta não encontrada"}
		}
		if err != nil {
			return err
		}
		if p.Status != "proposed" {
			return &HTTPError{http.StatusConflict, "not_pending", "a proposta já foi decidida (" + p.Status + ")"}
		}
		var n *string
		if note != "" {
			n = &note
		}
		if !approve {
			out, err = scan(tx.QueryRow(ctx, `UPDATE config_versions SET status='rejected', approved_by=$2, decision_note=$3, decided_at=now()
				WHERE config_id=$1 RETURNING `+cols, id, by, n))
			if err != nil {
				return err
			}
			return changed(ctx, tx, out, "rejected", nil, "", by)
		}
		if p.ProposedBy == by {
			return &HTTPError{http.StatusForbidden, "four_eyes", "quatro olhos: quem propôs a alteração não pode aprová-la"}
		}
		active, err := scan(tx.QueryRow(ctx, `SELECT `+cols+` FROM config_versions WHERE bundle=$1 AND status='active' FOR UPDATE`, p.Bundle))
		if err != nil {
			return err
		}
		if p.BaseConfigID == nil || *p.BaseConfigID != active.ConfigID {
			return &HTTPError{http.StatusConflict, "stale_proposal", "a versão ativa mudou depois da proposta: proponha de novo"}
		}
		if _, err := tx.Exec(ctx, `UPDATE config_versions SET status='superseded' WHERE config_id=$1`, active.ConfigID); err != nil {
			return err
		}
		out, err = scan(tx.QueryRow(ctx, `UPDATE config_versions SET status='active', approved_by=$2, decision_note=$3, decided_at=now()
			WHERE config_id=$1 RETURNING `+cols, id, by, n))
		if err != nil {
			return err
		}
		rev = revision(out.Bundle, out.ConfigID, out.Data)
		return changed(ctx, tx, out, "approved", active.Data, rev, by)
	})
	return out, rev, err
}
