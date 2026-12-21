package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/kafkax"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// chainLock serializa as inclusões para que a ordem de seq seja a ordem da cadeia.
const chainLock = 7_231_001

// Store grava e lê a trilha.
type Store struct{ db *pgxpool.Pool }

// Migrate aplica as migrações pendentes (usado pelo job audit-migrate, com o usuário dono).
func Migrate(ctx context.Context, db *pgxpool.Pool) ([]string, error) {
	if _, err := db.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		return nil, err
	}
	entries, err := fs.ReadDir(migrationsFS, "migrations")
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	var applied []string
	for _, name := range names {
		version := strings.TrimSuffix(name, ".sql")
		var exists bool
		if err := db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = $1)`, version).Scan(&exists); err != nil {
			return nil, err
		}
		if exists {
			continue
		}
		sql, err := fs.ReadFile(migrationsFS, "migrations/"+name)
		if err != nil {
			return nil, err
		}
		err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, string(sql)); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO schema_migrations (version) VALUES ($1)`, version)
			return err
		})
		if err != nil {
			return applied, fmt.Errorf("migração %s: %w", name, err)
		}
		applied = append(applied, version)
	}
	return applied, nil
}

// optString lê um campo string opcional de data.
func optString(data map[string]any, key string) *string {
	if v, ok := data[key].(string); ok && v != "" {
		return &v
	}
	return nil
}

// FromMessage monta o registro a partir do evento consumido.
func FromMessage(m kafkax.Message) *Record {
	env := m.Envelope
	var data map[string]any
	_ = json.Unmarshal(env.Data, &data)
	r := &Record{
		RecordID:        uuid.NewString(),
		SourceEventID:   env.EventID,
		EventType:       env.EventType,
		Topic:           m.Record.Topic,
		Partition:       m.Record.Partition,
		Offset:          m.Record.Offset,
		Producer:        env.Producer,
		OccurredAt:      env.OccurredAt.UTC().Truncate(time.Microsecond),
		TraceID:         env.TraceID,
		SimulationRunID: env.SimulationRunID,
		CaseID:          optString(data, "case_id"),
		ModelVersion:    optString(data, "model_version"),
		PolicyVersion:   optString(data, "policy_version"),
		Payload:         m.Raw,
		PayloadRaw:      m.Raw,
	}
	if a := env.Actor; a != nil {
		r.ActorType, r.ActorID, r.ActingFor = &a.Type, &a.ID, a.ActingFor
	}
	return r
}

// Append inclui o registro no fim da cadeia. Devolve false se o evento já estava gravado.
func (s *Store) Append(ctx context.Context, r *Record) (bool, error) {
	inserted := false
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, chainLock); err != nil {
			return err
		}
		var dup bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM audit_records WHERE source_event_id = $1)`, r.SourceEventID).Scan(&dup); err != nil {
			return err
		}
		if dup {
			return nil
		}
		prev := GenesisHash
		err := tx.QueryRow(ctx, `SELECT hash FROM audit_records ORDER BY seq DESC LIMIT 1`).Scan(&prev)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		r.RecordedAt = time.Now().UTC().Truncate(time.Microsecond)
		r.PrevHash = prev
		r.Hash = ComputeHash(prev, r)
		err = tx.QueryRow(ctx, `
			INSERT INTO audit_records (record_id, source_event_id, event_type, topic, kafka_partition,
				kafka_offset, producer, occurred_at, recorded_at, trace_id, simulation_run_id, case_id,
				actor_type, actor_id, acting_for, model_version, policy_version, payload, payload_raw,
				prev_hash, hash)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21)
			RETURNING seq`,
			r.RecordID, r.SourceEventID, r.EventType, r.Topic, r.Partition, r.Offset, r.Producer,
			r.OccurredAt, r.RecordedAt, r.TraceID, r.SimulationRunID, r.CaseID, r.ActorType, r.ActorID,
			r.ActingFor, r.ModelVersion, r.PolicyVersion, string(r.Payload), r.PayloadRaw, r.PrevHash, r.Hash,
		).Scan(&r.Seq)
		inserted = err == nil
		return err
	})
	return inserted, err
}

const selectCols = `seq, record_id, source_event_id, event_type, topic, kafka_partition, kafka_offset,
	producer, occurred_at, recorded_at, trace_id, simulation_run_id, case_id, actor_type, actor_id,
	acting_for, model_version, policy_version, payload, payload_raw, prev_hash, hash`

func scanRecord(row pgx.Row) (*Record, error) {
	r := &Record{}
	var payload []byte
	err := row.Scan(&r.Seq, &r.RecordID, &r.SourceEventID, &r.EventType, &r.Topic, &r.Partition,
		&r.Offset, &r.Producer, &r.OccurredAt, &r.RecordedAt, &r.TraceID, &r.SimulationRunID, &r.CaseID,
		&r.ActorType, &r.ActorID, &r.ActingFor, &r.ModelVersion, &r.PolicyVersion, &payload,
		&r.PayloadRaw, &r.PrevHash, &r.Hash)
	r.Payload = payload
	r.OccurredAt, r.RecordedAt = r.OccurredAt.UTC(), r.RecordedAt.UTC()
	return r, err
}

// Filter da consulta.
type Filter struct {
	TraceID, CaseID, Actor, EventType, SimulationRunID string
	TransferID                                         string // data.transfer_id (índice de expressão)
	AfterSeq                                           int64
	Limit                                              int
}

// Count conta os registros que atendem ao filtro (AfterSeq e Limit são ignorados).
func (s *Store) Count(ctx context.Context, f Filter) (int64, error) {
	where, args := []string{"true"}, []any{}
	add := func(col, val string) {
		if val != "" {
			args = append(args, val)
			where = append(where, fmt.Sprintf("%s = $%d", col, len(args)))
		}
	}
	add("trace_id", f.TraceID)
	add("case_id", f.CaseID)
	add("actor_id", f.Actor)
	add("event_type", f.EventType)
	add("simulation_run_id", f.SimulationRunID)
	add("(payload->'data'->>'transfer_id')", f.TransferID)
	var n int64
	err := s.db.QueryRow(ctx, "SELECT count(*) FROM audit_records WHERE "+strings.Join(where, " AND "), args...).Scan(&n)
	return n, err
}

// Query lista registros em ordem de seq.
func (s *Store) Query(ctx context.Context, f Filter) ([]*Record, error) {
	where := []string{"seq > $1"}
	args := []any{f.AfterSeq}
	add := func(col, val string) {
		if val != "" {
			args = append(args, val)
			where = append(where, fmt.Sprintf("%s = $%d", col, len(args)))
		}
	}
	add("trace_id", f.TraceID)
	add("case_id", f.CaseID)
	add("actor_id", f.Actor)
	add("event_type", f.EventType)
	add("simulation_run_id", f.SimulationRunID)
	add("(payload->'data'->>'transfer_id')", f.TransferID)
	args = append(args, f.Limit)
	q := fmt.Sprintf(`SELECT %s FROM audit_records WHERE %s ORDER BY seq LIMIT $%d`,
		selectCols, strings.Join(where, " AND "), len(args))
	rows, err := s.db.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Record{}
	for rows.Next() {
		r, err := scanRecord(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Verify recalcula a cadeia de fromSeq até toSeq (0 = até o fim).
func (s *Store) Verify(ctx context.Context, fromSeq, toSeq int64) (VerifyResult, error) {
	if fromSeq < 1 {
		fromSeq = 1
	}
	c := chainChecker{prev: GenesisHash, res: VerifyResult{OK: true, FromSeq: fromSeq}}
	if fromSeq > 1 {
		// Âncora: o hash gravado no registro anterior ao intervalo.
		err := s.db.QueryRow(ctx, `SELECT hash FROM audit_records WHERE seq < $1 ORDER BY seq DESC LIMIT 1`, fromSeq).Scan(&c.prev)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return c.res, err
		}
	}
	if toSeq <= 0 {
		toSeq = 1<<63 - 1
	}
	cursor := fromSeq - 1
	for {
		rows, err := s.db.Query(ctx, fmt.Sprintf(
			`SELECT %s FROM audit_records WHERE seq > $1 AND seq <= $2 ORDER BY seq LIMIT 1000`, selectCols), cursor, toSeq)
		if err != nil {
			return c.res, err
		}
		n := 0
		for rows.Next() {
			r, err := scanRecord(rows)
			if err != nil {
				rows.Close()
				return c.res, err
			}
			n++
			cursor = r.Seq
			if !c.check(r) {
				rows.Close()
				c.res.VerifiedAt = ts(time.Now())
				return c.res, nil
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return c.res, err
		}
		if n < 1000 {
			break
		}
	}
	c.res.VerifiedAt = ts(time.Now())
	return c.res, nil
}
