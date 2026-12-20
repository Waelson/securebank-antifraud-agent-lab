// Package outbox implementa o padrão transactional outbox: o evento é gravado na mesma
// transação do lançamento de negócio, junto com o traceparent, e um relay publica no
// Kafka. Assim nenhum consumidor perde evento, mesmo se o Kafka estiver fora na hora.
package outbox

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/waelson/securebank-antifraud-agent-lab/contracts"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/kafkax"
)

// DDL cria a tabela de outbox. Cada serviço que publica eventos inclui este SQL nas
// próprias migrações.
const DDL = `
CREATE TABLE IF NOT EXISTS outbox (
    id           bigserial PRIMARY KEY,
    event_id     uuid        NOT NULL UNIQUE,
    topic        text        NOT NULL,
    partition_key text       NOT NULL,
    payload      jsonb       NOT NULL,
    traceparent  text,
    created_at   timestamptz NOT NULL DEFAULT now(),
    published_at timestamptz,
    attempts     int         NOT NULL DEFAULT 0,
    last_error   text
);
CREATE INDEX IF NOT EXISTS outbox_pending_idx ON outbox (id) WHERE published_at IS NULL;
`

// Write grava o envelope na outbox dentro da transação do chamador. O evento é validado
// contra o schema aqui, para que o relay nunca publique algo inválido.
func Write(ctx context.Context, tx pgx.Tx, topic, key string, env kafkax.Envelope) error {
	raw, err := json.Marshal(env)
	if err != nil {
		return err
	}
	v, err := contracts.DefaultValidator()
	if err != nil {
		return err
	}
	if err := v.Validate(topic, raw); err != nil {
		return err
	}
	_, err = tx.Exec(ctx,
		`INSERT INTO outbox (event_id, topic, partition_key, payload, traceparent) VALUES ($1,$2,$3,$4,$5)`,
		env.EventID, topic, key, raw, kafkax.CurrentTraceparent(ctx))
	return err
}

// Relay lê a outbox em lotes e publica no Kafka, na ordem de gravação.
type Relay struct {
	DB       *pgxpool.Pool
	Producer *kafkax.Producer
	Batch    int
	Interval time.Duration
}

// Run publica até o contexto ser cancelado. Várias réplicas podem rodar juntas: o
// SELECT ... FOR UPDATE SKIP LOCKED evita publicar o mesmo evento duas vezes ao mesmo tempo.
func (r *Relay) Run(ctx context.Context) error {
	if r.Batch == 0 {
		r.Batch = 100
	}
	if r.Interval == 0 {
		r.Interval = 200 * time.Millisecond
	}
	t := time.NewTicker(r.Interval)
	defer t.Stop()
	for {
		n, err := r.publishBatch(ctx)
		if err != nil {
			slog.Error("outbox: relay", "erro", err)
		}
		if n == r.Batch {
			continue // ainda há fila
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}

func (r *Relay) publishBatch(ctx context.Context) (int, error) {
	tx, err := r.DB.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	rows, err := tx.Query(ctx, `
		SELECT id, topic, partition_key, payload, coalesce(traceparent,'')
		FROM outbox WHERE published_at IS NULL
		ORDER BY id LIMIT $1 FOR UPDATE SKIP LOCKED`, r.Batch)
	if err != nil {
		return 0, err
	}
	type item struct {
		id                 int64
		topic, key, parent string
		payload            []byte
	}
	var items []item
	for rows.Next() {
		var it item
		if err := rows.Scan(&it.id, &it.topic, &it.key, &it.payload, &it.parent); err != nil {
			rows.Close()
			return 0, err
		}
		items = append(items, it)
	}
	rows.Close()
	for _, it := range items {
		rec := &kgo.Record{Topic: it.topic, Key: []byte(it.key), Value: it.payload}
		kafkax.InjectTraceparent(rec, it.parent)
		if err := r.Producer.PublishRaw(ctx, rec); err != nil {
			_, _ = tx.Exec(ctx, `UPDATE outbox SET attempts = attempts + 1, last_error = $2 WHERE id = $1`, it.id, err.Error())
			_ = tx.Commit(ctx)
			return 0, fmt.Errorf("publicar %d: %w", it.id, err)
		}
		if _, err := tx.Exec(ctx, `UPDATE outbox SET published_at = now(), attempts = attempts + 1 WHERE id = $1`, it.id); err != nil {
			return 0, err
		}
	}
	return len(items), tx.Commit(ctx)
}
