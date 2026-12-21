package main

import (
	"context"

	"github.com/jackc/pgx/v5"

	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/auth"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/kafkax"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/outbox"
)

// docChange é o data de rag.document_changed (contracts/events/rag.document_changed.schema.json).
type docChange struct {
	Tenant         string         `json:"tenant"`
	DocumentID     string         `json:"document_id"`
	VersionID      string         `json:"version_id"`
	VersionNo      int            `json:"version_no"`
	Collection     string         `json:"collection"`
	Classification string         `json:"classification"`
	Title          string         `json:"title"`
	Change         string         `json:"change"`
	SHA256         string         `json:"sha256"`
	Status         string         `json:"status"`
	Reason         *string        `json:"reason,omitempty"`
	Alerts         map[string]int `json:"alerts,omitempty"`
	Approvers      []string       `json:"approvers,omitempty"`
	ApprovalDigest *string        `json:"approval_digest,omitempty"`
	ChunkCount     *int           `json:"chunk_count,omitempty"`
	ChunksDigest   *string        `json:"chunks_digest,omitempty"`
	EmbeddingModel *string        `json:"embedding_model,omitempty"`
	ValidFrom      string         `json:"valid_from"`
	ValidUntil     *string        `json:"valid_until"`
	PreviousID     *string        `json:"previous_version_id,omitempty"`
}

func actorOf(c *auth.Claims) *kafkax.Actor {
	if c == nil {
		return &kafkax.Actor{Type: "service", ID: serviceName}
	}
	t := c.ActorType
	if t == "" {
		t = "human"
	}
	return &kafkax.Actor{Type: t, ID: c.Username()}
}

func writeDocEvent(ctx context.Context, tx pgx.Tx, actor *kafkax.Actor, d docChange) error {
	env, err := kafkax.NewEnvelope(ctx, "rag.document_changed", "1.0", serviceName, d)
	if err != nil {
		return err
	}
	env.Actor = actor
	return outbox.Write(ctx, tx, "rag.document_changed", d.DocumentID, env)
}

// searchEvent é o data de rag.search_performed.
type searchEvent struct {
	Tenant         string         `json:"tenant"`
	SearchID       string         `json:"search_id"`
	CaseID         *string        `json:"case_id"`
	QuestionSHA256 string         `json:"question_sha256"`
	QuestionMasked string         `json:"question_masked"`
	Collections    []string       `json:"collections"`
	MaxClass       string         `json:"max_classification"`
	Found          bool           `json:"found"`
	TopScore       *float64       `json:"top_score"`
	Results        []searchResRef `json:"results"`
	LatencyMS      int            `json:"latency_ms"`
}

type searchResRef struct {
	ChunkID    string  `json:"chunk_id"`
	VersionID  string  `json:"version_id"`
	DocumentID string  `json:"document_id"`
	VersionNo  int     `json:"version_no"`
	Score      float64 `json:"score"`
	Model      string  `json:"embedding_model"`
}

func writeSearchEvent(ctx context.Context, tx pgx.Tx, actor *kafkax.Actor, e searchEvent) error {
	env, err := kafkax.NewEnvelope(ctx, "rag.search_performed", "1.0", serviceName, e)
	if err != nil {
		return err
	}
	env.Actor = actor
	return outbox.Write(ctx, tx, "rag.search_performed", e.SearchID, env)
}
