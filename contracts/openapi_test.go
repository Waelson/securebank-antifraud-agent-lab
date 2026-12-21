package contracts

import (
	"io/fs"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// Os contratos OpenAPI são a fonte das rotas: cada arquivo precisa ser OpenAPI 3.1, ter
// paths e só referenciar componentes que existem.
func TestOpenAPIContracts(t *testing.T) {
	want := map[string][]string{
		"core.openapi.yaml":          {"/pix/transfers", "/pix/transfers/{transfer_id}", "/pix/transfers/{transfer_id}/step-up", "/accounts/{account_id}"},
		"fraud.openapi.yaml":         {"/fraud/evaluate"},
		"ml-inferencia.openapi.yaml": {"/score", "/model"},
		"spi.openapi.yaml":           {"/spi/settlements", "/spi/settlements/{e2e_id}/returns", "/spi/med/requests"},
		"casos.openapi.yaml": {"/cases", "/cases/{case_id}", "/cases/{case_id}/audit", "/cases/{case_id}/assign", "/cases/{case_id}/escalate", "/cases/{case_id}/decision", "/cases/{case_id}/med", "/cases/{case_id}/facts",
			"/cases/{case_id}/context", "/cases/{case_id}/agent-outputs", "/cases/{case_id}/agent", "/cases/{case_id}/investigations", "/cases/{case_id}/contest", "/agent-metrics"},
		"pseudonimizador.openapi.yaml": {"/pseudonymize", "/reidentify"},
		"agente.openapi.yaml":          {"/agent/cases/{case_id}/dossier", "/agent/cases/{case_id}/chat", "/agent/worker"},
		"med.openapi.yaml":             {"/med/requests", "/med/agent-proposals", "/med/agent-usage"},
		"politicas.openapi.yaml":       {"/bundles/{file}", "/policy/{bundle}", "/policy/{bundle}/proposals", "/policy/{bundle}/kill-switch", "/policy/proposals/{id}/approve", "/policy/proposals/{id}/reject"},
		"rag.openapi.yaml": {"/whoami", "/collections", "/documents", "/documents/{id}", "/documents/{id}/rollback", "/versions", "/versions/{id}",
			"/versions/{id}/alerts/{alert}/resolve", "/versions/{id}/approve", "/versions/{id}/reject", "/versions/{id}/retire", "/versions/{id}/retry",
			"/search", "/usage", "/tenants"},
		"simulador.openapi.yaml": {"/runs", "/runs/{run_id}/stop", "/runs/{run_id}/data", "/runs/{run_id}/stream", "/runs/{run_id}/scoreboard", "/scenarios", "/accounts/generate"},
	}
	ofs := OpenAPIFS()
	for name, paths := range want {
		raw, err := fs.ReadFile(ofs, name)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if doc["openapi"] != "3.1.0" {
			t.Errorf("%s: openapi = %v, esperado 3.1.0", name, doc["openapi"])
		}
		p, _ := doc["paths"].(map[string]any)
		for _, want := range paths {
			if _, ok := p[want]; !ok {
				t.Errorf("%s: falta o path %s", name, want)
			}
		}
		comps, _ := doc["components"].(map[string]any)
		checkRefs(t, name, doc, comps)
	}
}

func checkRefs(t *testing.T, file string, node any, comps map[string]any) {
	switch v := node.(type) {
	case map[string]any:
		for k, child := range v {
			if k == "$ref" {
				ref, _ := child.(string)
				parts := strings.Split(strings.TrimPrefix(ref, "#/components/"), "/")
				if len(parts) != 2 {
					t.Errorf("%s: $ref inesperado %q", file, ref)
					continue
				}
				section, _ := comps[parts[0]].(map[string]any)
				if _, ok := section[parts[1]]; !ok {
					t.Errorf("%s: $ref para componente inexistente %q", file, ref)
				}
				continue
			}
			checkRefs(t, file, child, comps)
		}
	case []any:
		for _, child := range v {
			checkRefs(t, file, child, comps)
		}
	}
}
