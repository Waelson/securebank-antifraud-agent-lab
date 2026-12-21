package main

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/auth"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/opax"
)

func TestMaskKey(t *testing.T) {
	cases := map[string]string{
		"+5511999990001":     "+551******0001",
		"maria.silva@ex.com": "ma***@ex.com",
		"12345":              "*****",
		"7f3a91c0-aaaa-bbbb": "7f3a**********bbbb",
	}
	for in, want := range cases {
		if got := MaskKey(in); got != want {
			t.Errorf("MaskKey(%q) = %q, quero %q", in, got, want)
		}
	}
}

func TestPriority(t *testing.T) {
	s := 0.5
	if p := Priority(&s, 200000); p != 1000 {
		t.Fatalf("prioridade = %v", p)
	}
	if p := Priority(nil, 10000); p != 100 {
		t.Fatalf("sem score conta como 1: %v", p)
	}
}

// O input montado pela API, com a política real do repositório: um N1 não pede MED e um
// N2 com MFA recente pede, no próprio caso.
func TestPolicyInputWithRealPolicy(t *testing.T) {
	ctx := context.Background()
	src, err := os.ReadFile("../../policies/analista_acoes.rego")
	if err != nil {
		t.Fatal(err)
	}
	e, err := opax.New(ctx, opax.Policy{Package: "analista.acoes", Modules: map[string]string{"a.rego": string(src)}, Revision: "t",
		Data: map[string]any{"config": map[string]any{"limite_med_n2_centavos": map[string]any{"varejo": 500000, "alta_renda": 2000000, "pj": 5000000},
			"mfa_max_idade_s": 300, "justificativa_min_caracteres": 15, "med_analista_habilitado": true, "vinculos": map[string]any{}}}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	claims := func(user, role string) *auth.Claims {
		c := &auth.Claims{PreferredUsername: user, ActorType: "human", Segments: []string{"varejo", "alta_renda", "pj"}, AuthTime: now.Unix() - 20}
		c.RealmAccess.Roles = []string{"default-roles-securebank", role}
		return c
	}
	assignee := "lab.n2"
	c := &Case{CaseID: "c1", Segment: "varejo", AmountCents: 10000, FinalStatus: "COMPLETED", Status: "assigned", Assignee: &assignee, CustomerID: "x"}
	extra := map[string]any{"justification": "recebedor ligado a outras vítimas"}

	d, _ := e.Eval(ctx, PolicyInput("request_med", actorFrom(claims("lab.n2", "analista_n2"), now), c, extra))
	if !d.Allow {
		t.Fatalf("N2 deveria poder: %+v", d)
	}
	c.Assignee = ptr("lab.n1")
	d, _ = e.Eval(ctx, PolicyInput("request_med", actorFrom(claims("lab.n1", "analista_n1"), now), c, extra))
	if d.Allow || len(d.Deny) == 0 {
		t.Fatalf("N1 não deveria poder: %+v", d)
	}
	// Sem auth_time no token (ex.: token de serviço) não há MFA recente.
	cl := claims("lab.n2", "analista_n2")
	cl.AuthTime = 0
	c.Assignee = ptr("lab.n2")
	d, _ = e.Eval(ctx, PolicyInput("request_med", actorFrom(cl, now), c, extra))
	if d.Allow {
		t.Fatal("sem auth_time deveria negar")
	}
}

func ptr[T any](v T) *T { return &v }
