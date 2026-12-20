package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"
)

// GenesisHash é o prev_hash do primeiro registro.
var GenesisHash = strings.Repeat("0", 64)

// Record é uma linha da trilha de auditoria.
type Record struct {
	Seq             int64           `json:"seq"`
	RecordID        string          `json:"record_id"`
	SourceEventID   string          `json:"source_event_id"`
	EventType       string          `json:"event_type"`
	Topic           string          `json:"topic"`
	Partition       int32           `json:"kafka_partition"`
	Offset          int64           `json:"kafka_offset"`
	Producer        string          `json:"producer"`
	OccurredAt      time.Time       `json:"occurred_at"`
	RecordedAt      time.Time       `json:"recorded_at"`
	TraceID         string          `json:"trace_id"`
	SimulationRunID *string         `json:"simulation_run_id"`
	CaseID          *string         `json:"case_id"`
	ActorType       *string         `json:"actor_type"`
	ActorID         *string         `json:"actor_id"`
	ActingFor       *string         `json:"acting_for"`
	ModelVersion    *string         `json:"model_version"`
	PolicyVersion   *string         `json:"policy_version"`
	Payload         json.RawMessage `json:"payload"`
	PayloadRaw      []byte          `json:"-"`
	PrevHash        string          `json:"prev_hash"`
	Hash            string          `json:"hash"`
}

// hashedFields define exatamente o que entra no hash, numa ordem fixa. O payload entra
// pelo SHA-256 dos bytes originais, que ficam guardados em payload_raw.
type hashedFields struct {
	RecordID        string  `json:"record_id"`
	SourceEventID   string  `json:"source_event_id"`
	EventType       string  `json:"event_type"`
	Topic           string  `json:"topic"`
	Partition       int32   `json:"kafka_partition"`
	Offset          int64   `json:"kafka_offset"`
	Producer        string  `json:"producer"`
	OccurredAt      string  `json:"occurred_at"`
	RecordedAt      string  `json:"recorded_at"`
	TraceID         string  `json:"trace_id"`
	SimulationRunID *string `json:"simulation_run_id"`
	CaseID          *string `json:"case_id"`
	ActorType       *string `json:"actor_type"`
	ActorID         *string `json:"actor_id"`
	ActingFor       *string `json:"acting_for"`
	ModelVersion    *string `json:"model_version"`
	PolicyVersion   *string `json:"policy_version"`
	PayloadSHA256   string  `json:"payload_sha256"`
}

func ts(t time.Time) string { return t.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano) }

// ComputeHash = SHA-256(prev_hash || "\n" || JSON canônico dos campos do registro).
func ComputeHash(prevHash string, r *Record) string {
	ph := sha256.Sum256(r.PayloadRaw)
	f := hashedFields{
		RecordID: r.RecordID, SourceEventID: r.SourceEventID, EventType: r.EventType,
		Topic: r.Topic, Partition: r.Partition, Offset: r.Offset, Producer: r.Producer,
		OccurredAt: ts(r.OccurredAt), RecordedAt: ts(r.RecordedAt), TraceID: r.TraceID,
		SimulationRunID: r.SimulationRunID, CaseID: r.CaseID, ActorType: r.ActorType,
		ActorID: r.ActorID, ActingFor: r.ActingFor, ModelVersion: r.ModelVersion,
		PolicyVersion: r.PolicyVersion, PayloadSHA256: hex.EncodeToString(ph[:]),
	}
	b, _ := json.Marshal(f) // struct sem map: ordem dos campos é fixa
	h := sha256.New()
	h.Write([]byte(prevHash))
	h.Write([]byte{'\n'})
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

// VerifyResult é a resposta de GET /audit/verify.
type VerifyResult struct {
	OK             bool   `json:"ok"`
	Checked        int64  `json:"checked"`
	FromSeq        int64  `json:"from_seq"`
	LastSeq        int64  `json:"last_seq"`
	LastHash       string `json:"last_hash,omitempty"`
	FirstBrokenSeq *int64 `json:"first_broken_seq,omitempty"`
	Reason         string `json:"reason,omitempty"`
	VerifiedAt     string `json:"verified_at"`
}

// chainChecker confere registros em ordem de seq.
type chainChecker struct {
	prev string
	res  VerifyResult
}

func (c *chainChecker) check(r *Record) bool {
	fail := func(reason string) bool {
		s := r.Seq
		c.res.OK, c.res.FirstBrokenSeq, c.res.Reason = false, &s, reason
		return false
	}
	if r.PrevHash != c.prev {
		return fail("prev_hash não bate com o hash do registro anterior (registro removido, inserido ou reordenado)")
	}
	if ComputeHash(r.PrevHash, r) != r.Hash {
		return fail("hash não confere com o conteúdo (registro alterado)")
	}
	c.prev = r.Hash
	c.res.Checked++
	c.res.LastSeq, c.res.LastHash = r.Seq, r.Hash
	return true
}
