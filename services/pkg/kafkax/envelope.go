// Package kafkax implementa o envelope comum dos eventos e o produtor/consumidor do
// Kafka (franz-go) com propagação W3C traceparent nos headers das mensagens e validação
// contra o JSON Schema no produtor e no consumidor.
package kafkax

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"

	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/otelx"
)

// Actor identifica quem causou o evento.
type Actor struct {
	Type      string  `json:"type"` // human, agent, agent_on_behalf_of_human, service
	ID        string  `json:"id"`
	ActingFor *string `json:"acting_for,omitempty"`
	Version   *string `json:"version,omitempty"`
}

// Envelope é o cabeçalho comum (contracts/events/envelope.schema.json).
type Envelope struct {
	EventID         string          `json:"event_id"`
	EventType       string          `json:"event_type"`
	SchemaVersion   string          `json:"schema_version"`
	OccurredAt      time.Time       `json:"occurred_at"`
	TraceID         string          `json:"trace_id"`
	SimulationRunID *string         `json:"simulation_run_id"`
	Producer        string          `json:"producer"`
	Actor           *Actor          `json:"actor,omitempty"`
	Data            json.RawMessage `json:"data"`
}

// NewEnvelope monta um envelope com event_id novo, occurred_at agora (UTC, em
// milissegundos) e o trace_id do span atual.
func NewEnvelope(ctx context.Context, eventType, schemaVersion, producer string, data any) (Envelope, error) {
	raw, err := json.Marshal(data)
	if err != nil {
		return Envelope{}, err
	}
	return Envelope{
		EventID:       uuid.NewString(),
		EventType:     eventType,
		SchemaVersion: schemaVersion,
		OccurredAt:    time.Now().UTC().Truncate(time.Millisecond),
		TraceID:       otelx.TraceID(ctx),
		Producer:      producer,
		Data:          raw,
	}, nil
}
