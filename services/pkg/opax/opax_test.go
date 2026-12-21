package opax

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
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

func TestBundleRoundTrip(t *testing.T) {
	ctx := context.Background()
	var buf bytes.Buffer
	cfg := map[string]any{"limite": 5000}
	if err := Build(&buf, "r7", []string{"exemplo", "config"}, map[string]string{"exemplo.rego": policy}, cfg, "segredo"); err != nil {
		t.Fatal(err)
	}
	raw := buf.Bytes()
	p, err := ReadBundle(bytes.NewReader(raw), "exemplo.acoes", "segredo")
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(ctx, DenyAll("exemplo.acoes"))
	if err != nil {
		t.Fatal(err)
	}
	if d, _ := e.Eval(ctx, map[string]any{"actor_type": "human", "amount_cents": 1}); d.Allow || len(d.Deny) != 1 || e.Loaded() {
		t.Fatalf("antes do bundle deveria negar: %+v", d)
	}
	if err := e.Load(ctx, p); err != nil {
		t.Fatal(err)
	}
	if d, _ := e.Eval(ctx, map[string]any{"actor_type": "human", "amount_cents": 1000}); !d.Allow || d.Revision != "r7" {
		t.Fatalf("depois do bundle deveria permitir: %+v", d)
	}
	// Assinatura com outra chave é recusada.
	if _, err := ReadBundle(bytes.NewReader(raw), "exemplo.acoes", "outra-chave"); err == nil {
		t.Fatal("bundle com chave errada deveria ser recusado")
	}
}

func TestFollow(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var mu sync.Mutex
	limite := 5000
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		rev := fmt.Sprintf("r%d", limite)
		cfg := map[string]any{"limite": limite}
		mu.Unlock()
		if r.Header.Get("If-None-Match") == rev {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", rev)
		_ = Build(w, rev, []string{"exemplo", "config"}, map[string]string{"exemplo.rego": policy}, cfg, "k")
	}))
	defer srv.Close()
	e, _ := New(ctx, DenyAll("exemplo.acoes"))
	go func() {
		_ = e.Follow(ctx, BundleSource{URL: srv.URL, HTTP: srv.Client(), Key: "k", Interval: 20 * time.Millisecond})
	}()
	waitRev := func(want string) {
		t.Helper()
		for i := 0; i < 200 && e.Revision() != want; i++ {
			time.Sleep(10 * time.Millisecond)
		}
		if e.Revision() != want {
			t.Fatalf("revisão %q, esperada %q", e.Revision(), want)
		}
	}
	waitRev("r5000")
	mu.Lock()
	limite = 100
	mu.Unlock()
	waitRev("r100")
	if d, _ := e.Eval(ctx, map[string]any{"actor_type": "human", "amount_cents": 1000}); d.Allow {
		t.Fatal("o novo limite deveria valer sem reiniciar")
	}
}

func TestEvalInfo(t *testing.T) {
	ctx := context.Background()
	e, err := New(ctx, Policy{Package: "exemplo.info", Revision: "r1", Modules: map[string]string{"i.rego": `package exemplo.info
import rego.v1
default allow := true
info := {"dobro": input.n * 2}
`}})
	if err != nil {
		t.Fatal(err)
	}
	d, err := e.Eval(ctx, map[string]any{"n": 21})
	if err != nil || !d.Allow || d.Info["dobro"] != json.Number("42") && d.Info["dobro"] != float64(42) {
		t.Fatalf("info: %+v %v (%T)", d, err, d.Info["dobro"])
	}
}
