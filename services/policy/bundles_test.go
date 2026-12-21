package main

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"

	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/opax"
)

const dir = "../../policies"

func TestDefaultsCompileAndEvaluate(t *testing.T) {
	d := definitions["analista"]
	mods, err := d.Sources(dir)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(dir + "/" + d.Defaults)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Check(context.Background(), mods, raw); err != nil {
		t.Fatal(err)
	}
	// O bundle montado pelo servidor é lido e verificado pelo cliente (opax).
	var buf bytes.Buffer
	rev := Revision("analista", 1, mods, compact(raw))
	if !strings.HasPrefix(rev, "analista-c1-") {
		t.Fatalf("revisão inesperada: %s", rev)
	}
	if err := opax.Build(&buf, rev, d.Roots, mods, map[string]any{"mfa_max_idade_s": 300}, "k"); err != nil {
		t.Fatal(err)
	}
	p, err := opax.ReadBundle(&buf, d.Package, "k")
	if err != nil || p.Revision != rev {
		t.Fatalf("bundle: %v %+v", err, p.Revision)
	}
}

func TestValidateAnalista(t *testing.T) {
	ok := `{"limite_med_n2_centavos":{"varejo":1,"alta_renda":2,"pj":3},"mfa_max_idade_s":300,
		"justificativa_min_caracteres":15,"med_analista_habilitado":true,"vinculos":{}}`
	if err := validateAnalista([]byte(ok)); err != nil {
		t.Fatal(err)
	}
	bad := map[string]string{
		"campo desconhecido": strings.Replace(ok, `"vinculos"`, `"extra":1,"vinculos"`, 1),
		"segmento faltando":  strings.Replace(ok, `,"pj":3`, ``, 1),
		"mfa longo demais":   strings.Replace(ok, `300`, `86400`, 1),
		"sem kill switch":    strings.Replace(ok, `"med_analista_habilitado":true,`, ``, 1),
		"limite negativo":    strings.Replace(ok, `"varejo":1`, `"varejo":-1`, 1),
	}
	for name, raw := range bad {
		if err := validateAnalista([]byte(raw)); err == nil {
			t.Errorf("%s: deveria ser recusado", name)
		}
	}
}

func TestMCPDefaults(t *testing.T) {
	d := definitions["mcp"]
	mods, err := d.Sources("../../policies")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := readFile("../../policies", d.Defaults)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Check(context.Background(), mods, raw); err != nil {
		t.Fatalf("config inicial do mcp deveria ser válida: %v", err)
	}
	bad := map[string]string{
		"sem kill switch":    `{"tenant":"antifraude","papeis_analista":["analista_n2"],"clientes":{}}`,
		"servidor errado":    `{"ferramentas_habilitadas":true,"tenant":"antifraude","papeis_analista":["analista_n2"],"clientes":{"x":{"modo":"proprio","ferramentas":["mcp-med/propose_med"]}}}`,
		"modo desconhecido":  `{"ferramentas_habilitadas":true,"tenant":"antifraude","papeis_analista":["analista_n2"],"clientes":{"x":{"modo":"autonomo","ferramentas":[]}}}`,
		"campo desconhecido": `{"ferramentas_habilitadas":true,"tenant":"antifraude","papeis_analista":["a"],"clientes":{},"med":true}`,
		"sem papel analista": `{"ferramentas_habilitadas":true,"tenant":"antifraude","papeis_analista":[],"clientes":{}}`,
	}
	for name, cfg := range bad {
		if err := d.Validate([]byte(cfg)); err == nil {
			t.Errorf("%s: deveria ser inválida", name)
		}
	}
}
