package main

import (
	"bytes"
	"context"
	"encoding/json"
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
		"servidor errado":    `{"ferramentas_habilitadas":true,"tenant":"antifraude","papeis_analista":["analista_n2"],"clientes":{"x":{"modo":"proprio","ferramentas":["mcp-spi/execute_med"]}}}`,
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

func TestAutonomiaDefaults(t *testing.T) {
	d := definitions["autonomia"]
	mods, err := d.Sources(dir)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := readFile(dir, d.Defaults)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Check(context.Background(), mods, raw); err != nil {
		t.Fatalf("config inicial da autonomia deveria ser válida: %v", err)
	}
	var cfg map[string]any
	_ = json.Unmarshal(raw, &cfg)
	if cfg["med_automatico_habilitado"] != false {
		t.Fatal("a carga inicial precisa vir com o MED automático desligado")
	}
	bad := map[string]func(map[string]any){
		"sem kill switch":        func(c map[string]any) { delete(c, "med_automatico_habilitado") },
		"pesos não somam 1":      func(c map[string]any) { c["pesos"] = map[string]any{"agente": 0.9, "evidencias": 0.4} },
		"confiança acima de 1":   func(c map[string]any) { c["confianca_minima"] = 1.5 },
		"segmento faltando":      func(c map[string]any) { delete(c["limite_valor_centavos"].(map[string]any), "pj") },
		"tipologia desconhecida": func(c map[string]any) { c["tipologias_permitidas"] = []any{"qualquer"} },
		"sinal desconhecido":     func(c map[string]any) { c["sinais"].(map[string]any)["outro"] = 1 },
		"limite diário enorme":   func(c map[string]any) { c["limite_diario"] = 100000 },
		"campo desconhecido":     func(c map[string]any) { c["med_sem_limite"] = true },
	}
	for name, mut := range bad {
		var c map[string]any
		_ = json.Unmarshal(raw, &c)
		mut(c)
		b, _ := json.Marshal(c)
		if err := d.Validate(b); err == nil {
			t.Errorf("%s: deveria ser inválida", name)
		}
	}
}

func TestKillSwitches(t *testing.T) {
	for bundle, want := range map[string][]string{"analista": {"med_analista"}, "mcp": {"ferramentas", "worker"}, "autonomia": {"med_automatico"}} {
		d := definitions[bundle]
		raw, err := readFile(dir, d.Defaults)
		if err != nil {
			t.Fatal(err)
		}
		mods, _ := d.Sources(dir)
		for _, name := range want {
			var cfg map[string]any
			_ = json.Unmarshal(raw, &cfg)
			if err := d.Switches[name](cfg); err != nil {
				t.Fatalf("%s/%s: %v", bundle, name, err)
			}
			b, _ := json.Marshal(cfg)
			// O data.config desligado continua válido (o kill switch não quebra o bundle).
			if err := d.Check(context.Background(), mods, b); err != nil {
				t.Errorf("%s/%s: config desligada inválida: %v", bundle, name, err)
			}
		}
	}
	// Worker: só o client do worker desliga.
	var cfg map[string]any
	raw, _ := readFile(dir, definitions["mcp"].Defaults)
	_ = json.Unmarshal(raw, &cfg)
	cfg["clientes"].(map[string]any)[workerClient].(map[string]any)["habilitado"] = true
	_ = definitions["mcp"].Switches["worker"](cfg)
	cl := cfg["clientes"].(map[string]any)
	if cl[workerClient].(map[string]any)["habilitado"] != false || cl["agente-investigador"].(map[string]any)["habilitado"] != nil {
		t.Fatalf("kill switch do worker mexeu no client errado: %v", cl)
	}
}

func TestUpgradeAcrescentaWorkerDesligado(t *testing.T) {
	d := definitions["mcp"]
	raw, _ := readFile(dir, d.Defaults)
	var defaults, fase5 map[string]any
	_ = json.Unmarshal(raw, &defaults)
	_ = json.Unmarshal(raw, &fase5)
	delete(fase5["clientes"].(map[string]any), workerClient)
	if !d.Upgrade(fase5, defaults) {
		t.Fatal("deveria acrescentar o client do worker")
	}
	w := fase5["clientes"].(map[string]any)[workerClient].(map[string]any)
	if w["habilitado"] != false {
		t.Fatalf("o worker entra desligado: %v", w)
	}
	if d.Upgrade(fase5, defaults) {
		t.Fatal("segunda vez não muda nada")
	}
}
