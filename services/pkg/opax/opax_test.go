package opax

import (
	"context"
	"testing"
)

const policy = `package exemplo.acoes

default allow := false

allow if {
	input.actor_type == "human"
	input.amount_cents <= data.config.limite
}

deny contains "valor acima do limite" if input.amount_cents > data.config.limite
deny contains "agente não pode executar" if input.actor_type == "agent"
`

func TestEval(t *testing.T) {
	ctx := context.Background()
	e, err := New(ctx, Policy{
		Package:  "exemplo.acoes",
		Modules:  map[string]string{"exemplo.rego": policy},
		Data:     map[string]any{"config": map[string]any{"limite": 5000}},
		Revision: "r1",
	})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		in    map[string]any
		allow bool
		deny  int
	}{
		{"permitido", map[string]any{"actor_type": "human", "amount_cents": 1000}, true, 0},
		{"acima do limite", map[string]any{"actor_type": "human", "amount_cents": 9000}, false, 1},
		{"agente acima do limite", map[string]any{"actor_type": "agent", "amount_cents": 9000}, false, 2},
	}
	for _, c := range cases {
		d, err := e.Eval(ctx, c.in)
		if err != nil {
			t.Fatal(err)
		}
		if d.Allow != c.allow || len(d.Deny) != c.deny || d.Revision != "r1" {
			t.Errorf("%s: %+v", c.name, d)
		}
	}

	// Política que não compila não substitui a atual.
	if err := e.Load(ctx, Policy{Package: "exemplo.acoes", Modules: map[string]string{"x.rego": "package exemplo.acoes\nallow if {"}}); err == nil {
		t.Fatal("esperava erro de compilação")
	}
	if d, _ := e.Eval(ctx, map[string]any{"actor_type": "human", "amount_cents": 1}); !d.Allow {
		t.Fatal("a política anterior deveria continuar valendo")
	}
}
