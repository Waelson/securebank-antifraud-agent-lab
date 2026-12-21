package main

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

type fakeState struct {
	st  State
	err error
}

func (f fakeState) Read(context.Context, string, string) (State, error) { return f.st, f.err }

type fakeML struct {
	res        MLResult
	err        error
	calls      int
	got        json.RawMessage
	explainMin float64
}

func (f *fakeML) Score(_ context.Context, raw json.RawMessage, _ State, explainMin float64) (MLResult, error) {
	f.calls++
	f.got = raw
	f.explainMin = explainMin
	return f.res, f.err
}

func testReq(segment string) (Request, json.RawMessage) {
	r := Request{TransferID: "t1", CustomerID: "c1", AccountID: "a1", Segment: segment, AmountCents: 1000,
		RequestedAt: time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)}
	r.Destination.PixKey = "chave"
	raw, _ := json.Marshal(r)
	return r, raw
}

func TestBandsV2(t *testing.T) {
	b, err := LoadBands(nil)
	if err != nil {
		t.Fatal(err)
	}
	if b.PolicyVersion != "faixas-v2" {
		t.Fatalf("política %s", b.PolicyVersion)
	}
	cases := []struct {
		seg   string
		score float64
		want  string
	}{
		{"varejo", 0.009, "APPROVED"}, {"varejo", 0.01, "APPROVED_FLAGGED"}, {"varejo", 0.10, "STEP_UP"},
		{"varejo", 0.90, "BLOCKED"}, {"alta_renda", 0.015, "APPROVED"}, {"pj", 0.02, "APPROVED_FLAGGED"},
		{"desconhecido", 0.95, "BLOCKED"},
	}
	for _, c := range cases {
		if got := b.Decide(c.seg, c.score); got != c.want {
			t.Errorf("%s %.3f: %s, queria %s", c.seg, c.score, got, c.want)
		}
	}
	if _, err := LoadBands([]byte(`{"policy_version":"x","segments":{"varejo":{"flag":0.5,"step_up":0.4,"block":0.9}}}`)); err == nil {
		t.Error("faixas fora de ordem deveriam falhar")
	}
}

func TestGatewayUsaModeloEFaixas(t *testing.T) {
	b, _ := LoadBands(nil)
	ml := &fakeML{res: MLResult{Score: 0.5, ModelVersion: "antifraude-xgb/v3", Reasons: []Reason{{Feature: "device_new", Value: true, Contribution: 1.2}}}}
	ml.res.Shadow = &struct {
		Score        float64 `json:"score"`
		ModelVersion string  `json:"model_version"`
	}{0.95, "antifraude-xgb/v4"}
	g := &Gateway{Bands: b, State: fakeState{}, ML: ml}
	req, raw := testReq("varejo")
	res, err := g.Evaluate(context.Background(), req, raw)
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision != "STEP_UP" || res.ModelVersion != "antifraude-xgb/v3" || len(res.Reasons) != 1 {
		t.Fatalf("resultado inesperado: %+v", res)
	}
	// O shadow nunca decide.
	if res.ShadowScore == nil || *res.ShadowScore != 0.95 || res.ShadowDecision != "BLOCKED" {
		t.Fatalf("shadow: %+v", res)
	}
	if string(ml.got) != string(raw) {
		t.Fatal("o corpo original deveria ir sem mudança para a inferência")
	}
	if ml.explainMin != b.Segments["varejo"].Flag {
		t.Fatalf("motivos deveriam ser pedidos a partir do flag do segmento, veio %v", ml.explainMin)
	}
}

func TestRegraDuraNaoDependeDoModelo(t *testing.T) {
	b, _ := LoadBands(nil)
	ml := &fakeML{err: errors.New("fora do ar")}
	g := &Gateway{Bands: b, Blocklist: map[string]bool{"chave": true}, State: fakeState{err: errors.New("redis fora")}, ML: ml}
	req, raw := testReq("pj")
	res, err := g.Evaluate(context.Background(), req, raw)
	if err != nil || res.Decision != "BLOCKED" || res.ModelVersion != RulesModelVersion || ml.calls != 0 {
		t.Fatalf("regra dura: %+v %v (chamadas ao modelo: %d)", res, err, ml.calls)
	}
}

func TestFalhasViramErro(t *testing.T) {
	b, _ := LoadBands(nil)
	req, raw := testReq("varejo")
	g := &Gateway{Bands: b, State: fakeState{err: errors.New("timeout")}, ML: &fakeML{}}
	if _, err := g.Evaluate(context.Background(), req, raw); !errors.Is(err, ErrState) {
		t.Fatalf("queria ErrState, veio %v", err)
	}
	g = &Gateway{Bands: b, State: fakeState{}, ML: &fakeML{err: errors.New("503")}}
	if _, err := g.Evaluate(context.Background(), req, raw); !errors.Is(err, ErrModel) {
		t.Fatalf("queria ErrModel, veio %v", err)
	}
}

func TestKeyHashIgualAoPython(t *testing.T) {
	// python/securebank-ml/tests/test_paridade.py usa o mesmo vetor.
	if got := KeyHash("chave-teste@securebank"); got != "50f8b84447bc02304e4a75474d045974" {
		t.Fatalf("hash %s", got)
	}
}
