package contracts

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCatalogSchemasCompile(t *testing.T) {
	cat, err := LoadCatalog()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, tp := range cat.Topics {
		if seen[tp.Name] {
			t.Errorf("tópico duplicado: %s", tp.Name)
		}
		seen[tp.Name] = true
		if tp.Partitions < 1 {
			t.Errorf("%s: partitions precisa ser >= 1", tp.Name)
		}
	}
	if _, err := NewValidator(); err != nil {
		t.Fatal(err)
	}
}

// Cada arquivo em events/examples/<tópico>.valid*.json precisa passar e
// cada <tópico>.invalid*.json precisa falhar.
func TestExamples(t *testing.T) {
	v, err := NewValidator()
	if err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob("events/examples/*.json")
	if len(files) == 0 {
		t.Fatal("nenhum exemplo encontrado")
	}
	for _, f := range files {
		base := filepath.Base(f)
		var topic string
		var wantValid bool
		switch {
		case strings.Contains(base, ".valid"):
			topic, wantValid = base[:strings.Index(base, ".valid")], true
		case strings.Contains(base, ".invalid"):
			topic = base[:strings.Index(base, ".invalid")]
		default:
			t.Fatalf("%s: nome precisa conter .valid ou .invalid", base)
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		err = v.Validate(topic, raw)
		if wantValid && err != nil {
			t.Errorf("%s deveria ser válido: %v", base, err)
		}
		if !wantValid && err == nil {
			t.Errorf("%s deveria ser inválido", base)
		}
	}
}

func TestEnvelopeOnlyForTopicWithoutSchema(t *testing.T) {
	v, err := NewValidator()
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(`{"event_id":"7d0c6f6e-3a7b-4c5e-9f39-1f2a0c6e7b11","event_type":"pix.transfer.decided",
	"schema_version":"1.0","occurred_at":"2026-12-20T15:30:00Z","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736",
	"producer":"core","data":{"qualquer":"coisa"}}`)
	if err := v.Validate("pix.transfer.decided", raw); err != nil {
		t.Fatal(err)
	}
}
