package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/opax"
)

// Definition descreve um bundle servido: pacote, arquivos Rego (vindos do Git, copiados
// para a imagem em POLICIES_DIR), o data.config inicial e a validação das propostas.
type Definition struct {
	Name     string
	Package  string
	Roots    []string
	Files    []string // relativos a POLICIES_DIR
	Defaults string   // JSON do data.config inicial, relativo a POLICIES_DIR
	Validate func(raw []byte) error
	// Probe é um input de exemplo: a proposta só é aceita se a política avaliar sem erro.
	Probe map[string]any
}

var definitions = map[string]*Definition{
	"analista": {
		Name:     "analista",
		Package:  "analista.acoes",
		Roots:    []string{"analista", "config"},
		Files:    []string{"analista_acoes.rego"},
		Defaults: "analista_acoes.config.json",
		Validate: validateAnalista,
		Probe: map[string]any{
			"action": "request_med", "justification": "teste de compilação da proposta",
			"actor": map[string]any{"id": "probe", "roles": []string{"analista_n2"}, "actor_type": "human", "mfa_age_s": 10, "segments": []string{"varejo"}},
			"case": map[string]any{"status": "assigned", "assignee": "probe", "segment": "varejo", "amount_cents": 100,
				"customer_id": "c", "settled": true, "med_status": nil, "outcome": nil},
		},
	},
	// Fase 5: ferramentas MCP do agente. data.config traz o kill switch e a allowlist por client.
	"mcp": {
		Name:     "mcp",
		Package:  "mcp.ferramentas",
		Roots:    []string{"mcp", "config"},
		Files:    []string{"mcp_ferramentas.rego"},
		Defaults: "mcp_ferramentas.config.json",
		Validate: validateMCP,
		Probe: map[string]any{
			"server": "mcp-casos", "tool": "get_case_summary",
			"actor": map[string]any{"client": "agente-assistente", "actor_type": "agent", "subject": "probe", "username": "probe",
				"roles": []string{"analista_n2"}, "segments": []string{"varejo"}, "tenant": "antifraude"},
			"case": map[string]any{"status": "open", "segment": "varejo"}, "entities": []string{}, "case_entities": []string{},
		},
	},
}

// MCPConfig é o formato do data.config de mcp.ferramentas.
type MCPConfig struct {
	Habilitadas *bool                `json:"ferramentas_habilitadas"`
	Tenant      string               `json:"tenant"`
	Papeis      []string             `json:"papeis_analista"`
	Clientes    map[string]MCPClient `json:"clientes"`
}

type MCPClient struct {
	Modo        string   `json:"modo"`
	Ferramentas []string `json:"ferramentas"`
}

var (
	mcpServers = []string{"mcp-casos", "mcp-clientes", "mcp-conhecimento"}
	mcpModes   = []string{"em_nome_do_analista", "proprio"}
)

func validateMCP(raw []byte) error {
	var c MCPConfig
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return fmt.Errorf("config inválida: %w", err)
	}
	var errs []error
	if c.Habilitadas == nil {
		errs = append(errs, errors.New("ferramentas_habilitadas é obrigatório (kill switch)"))
	}
	if c.Tenant == "" {
		errs = append(errs, errors.New("tenant é obrigatório"))
	}
	if len(c.Papeis) == 0 {
		errs = append(errs, errors.New("papeis_analista precisa de ao menos um papel"))
	}
	for name, cl := range c.Clientes {
		if !contains(mcpModes, cl.Modo) {
			errs = append(errs, fmt.Errorf("clientes.%s.modo deve ser em_nome_do_analista ou proprio", name))
		}
		for _, f := range cl.Ferramentas {
			server, tool, ok := strings.Cut(f, "/")
			if !ok || !contains(mcpServers, server) || tool == "" {
				errs = append(errs, fmt.Errorf("clientes.%s: ferramenta %q deve ser <servidor>/<ferramenta> de um servidor conhecido", name, f))
			}
		}
	}
	return errors.Join(errs...)
}

// AnalistaConfig é o formato do data.config de analista.acoes.
type AnalistaConfig struct {
	LimiteMEDN2           map[string]int64    `json:"limite_med_n2_centavos"`
	MFAMaxIdadeS          int                 `json:"mfa_max_idade_s"`
	JustificativaMinimo   int                 `json:"justificativa_min_caracteres"`
	MEDAnalistaHabilitado *bool               `json:"med_analista_habilitado"`
	Vinculos              map[string][]string `json:"vinculos"`
}

var segments = []string{"varejo", "alta_renda", "pj"}

func validateAnalista(raw []byte) error {
	var c AnalistaConfig
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return fmt.Errorf("config inválida: %w", err)
	}
	var errs []error
	for _, s := range segments {
		v, ok := c.LimiteMEDN2[s]
		if !ok {
			errs = append(errs, fmt.Errorf("limite_med_n2_centavos.%s é obrigatório", s))
		} else if v < 0 || v > 1_000_000_000 {
			errs = append(errs, fmt.Errorf("limite_med_n2_centavos.%s fora do intervalo (0 a R$ 10 milhões)", s))
		}
	}
	for k := range c.LimiteMEDN2 {
		if !contains(segments, k) {
			errs = append(errs, fmt.Errorf("segmento desconhecido em limite_med_n2_centavos: %s", k))
		}
	}
	if c.MFAMaxIdadeS < 30 || c.MFAMaxIdadeS > 3600 {
		errs = append(errs, errors.New("mfa_max_idade_s deve ficar entre 30 e 3600"))
	}
	if c.JustificativaMinimo < 1 || c.JustificativaMinimo > 500 {
		errs = append(errs, errors.New("justificativa_min_caracteres deve ficar entre 1 e 500"))
	}
	if c.MEDAnalistaHabilitado == nil {
		errs = append(errs, errors.New("med_analista_habilitado é obrigatório"))
	}
	if c.Vinculos == nil {
		errs = append(errs, errors.New("vinculos é obrigatório (use {} se não houver)"))
	}
	return errors.Join(errs...)
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// Sources lê os arquivos Rego da definição.
func (d *Definition) Sources(dir string) (map[string]string, error) {
	out := map[string]string{}
	for _, f := range d.Files {
		raw, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil {
			return nil, err
		}
		out[f] = string(raw)
	}
	return out, nil
}

// Revision identifica o bundle: nome, versão do data.config e hash do Rego + config.
func Revision(name string, configID int64, modules map[string]string, config []byte) string {
	h := sha256.New()
	names := make([]string, 0, len(modules))
	for n := range modules {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		h.Write([]byte(n))
		h.Write([]byte(modules[n]))
	}
	h.Write(config)
	return fmt.Sprintf("%s-c%d-%s", name, configID, hex.EncodeToString(h.Sum(nil))[:8])
}

// Check compila a política com a config proposta e avalia o input de exemplo.
func (d *Definition) Check(ctx context.Context, modules map[string]string, raw []byte) error {
	if err := d.Validate(raw); err != nil {
		return err
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return err
	}
	e, err := opax.New(ctx, opax.Policy{Package: d.Package, Modules: modules, Data: map[string]any{"config": cfg}, Revision: "proposta"})
	if err != nil {
		return err
	}
	_, err = e.Eval(ctx, d.Probe)
	return err
}
