package main

import (
	"fmt"
	"testing"
	"time"
)

func chain(n int) []*Record {
	prev := GenesisHash
	out := make([]*Record, 0, n)
	for i := range n {
		r := &Record{
			Seq: int64(i + 1), RecordID: fmt.Sprintf("r%d", i), SourceEventID: fmt.Sprintf("e%d", i),
			EventType: "platform.smoke_test", Topic: "platform.smoke_test", Producer: "t",
			OccurredAt: time.Date(2026, 12, 20, 15, 30, 0, 123456789, time.UTC),
			RecordedAt: time.Now(), TraceID: "4bf92f3577b34da6a3ce929d0e0e4736",
			PayloadRaw: []byte(fmt.Sprintf(`{"n":%d}`, i)), PrevHash: prev,
		}
		r.Hash = ComputeHash(prev, r)
		prev = r.Hash
		out = append(out, r)
	}
	return out
}

func verify(rs []*Record) VerifyResult {
	c := chainChecker{prev: GenesisHash, res: VerifyResult{OK: true}}
	for _, r := range rs {
		if !c.check(r) {
			break
		}
	}
	return c.res
}

func TestChainOK(t *testing.T) {
	if res := verify(chain(5)); !res.OK || res.Checked != 5 {
		t.Fatalf("%+v", res)
	}
}

func TestHashIgnoresSubMicrosecond(t *testing.T) {
	// O PostgreSQL guarda microssegundos; o hash não pode depender dos nanossegundos.
	r := chain(1)[0]
	h := r.Hash
	r.OccurredAt = r.OccurredAt.Truncate(time.Microsecond)
	r.RecordedAt = r.RecordedAt.Truncate(time.Microsecond).In(time.FixedZone("BRT", -3*3600))
	if ComputeHash(GenesisHash, r) != h {
		t.Fatal("hash mudou só por precisão ou fuso")
	}
}

func TestDetectsTampering(t *testing.T) {
	cases := map[string]func([]*Record) []*Record{
		"payload alterado": func(rs []*Record) []*Record { rs[2].PayloadRaw = []byte(`{"n":999}`); return rs },
		"ator alterado":    func(rs []*Record) []*Record { a := "intruso"; rs[2].ActorID = &a; return rs },
		"registro removido": func(rs []*Record) []*Record {
			return append(rs[:2:2], rs[3:]...)
		},
		"reordenado": func(rs []*Record) []*Record { rs[1], rs[2] = rs[2], rs[1]; return rs },
	}
	for name, tamper := range cases {
		res := verify(tamper(chain(5)))
		if res.OK || res.FirstBrokenSeq == nil {
			t.Errorf("%s: não detectado: %+v", name, res)
		}
	}
}
