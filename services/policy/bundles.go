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
	// Switches são os kill switches do bundle: cada um devolve o data.config com aquela
	// autonomia desligada. Desligar não precisa de quatro olhos (é o lado seguro); religar,
	// como qualquer outra mudança, precisa.
	Switches map[string]func(cfg map[string]any) error
	// Upgrade acrescenta ao data.config ativo o que uma fase nova precisa, sempre do lado
	// seguro (ex.: um client novo, desligado). Devolve true se mudou algo.
	Upgrade func(cfg map[string]any, defaults map[string]any) bool
}

var definitions = map[string]*Definition{
	"analista": {
		Name:     "analista",
		Package:  "analista.acoes",
		Roots:    []string{"analista", "config"},
		Files:    []string{"analista_acoes.rego"},
		Defaults: "analista_acoes.config.json",
		Validate: validateAnalista,
		Switches: map[string]func(map[string]any) error{
			"med_analista": func(c map[string]any) error { c["med_analista_habilitado"] = false; return nil },
		},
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
		// Fase 6: uma instalação da fase 5 não tem o client do worker autônomo. Ele entra
		// como está na carga inicial, desligado (habilitado=false): ligar exige quatro olhos.
		Upgrade: func(cfg, defaults map[string]any) bool {
			cl, _ := cfg["clientes"].(map[string]any)
			def, _ := defaults["clientes"].(map[string]any)
			w, ok := def[workerClient].(map[string]any)
			if cl == nil || !ok || cl[workerClient] != nil {
				return false
			}
			w["habilitado"] = false
			cl[workerClient] = w
			return true
		},
		Switches: map[string]func(map[string]any) error{
			"ferramentas": func(c map[string]any) error { c["ferramentas_habilitadas"] = false; return nil },
			// Fase 6: o worker autônomo para de investigar (as ferramentas dele são negadas).
			"worker": func(c map[string]any) error {
				cl, _ := c["clientes"].(map[string]any)
				w, ok := cl[workerClient].(map[string]any)
				if !ok {
					return fmt.Errorf("data.config sem o client %s", workerClient)
				}
				w["habilitado"] = false
				return nil
			},
		},
		Probe: map[string]any{
			"server": "mcp-casos", "tool": "get_case_summary",
			"actor": map[string]any{"client": "agente-assistente", "actor_type": "agent", "subject": "probe", "username": "probe",
				"roles": []string{"analista_n2"}, "segments": []string{"varejo"}, "tenant": "antifraude"},
			"case": map[string]any{"status": "open", "segment": "varejo"}, "entities": []string{}, "case_entities": []string{},
		},
	},
}

// workerClient é o client do worker autônomo por evento (fase 6).
const workerClient = "agente-autonomo"

func init() {
	// Fase 6: autonomia do agente para o MED. data.config traz o kill switch, os limites por
	// segmento, o teto diário, a confiança mínima e os pesos da confiança composta.
	definitions["autonomia"] = &Definition{
		Name:     "autonomia",
		Package:  "med.autonomia",
		Roots:    []string{"med", "config"},
		Files:    []string{"med_autonomia.rego"},
		Defaults: "med_autonomia.config.json",
		Validate: validateAutonomia,
		Switches: map[string]func(map[string]any) error{
			"med_automatico": func(c map[string]any) error { c["med_automatico_habilitado"] = false; return nil },
		},
		Probe: map[string]any{
			"actor": map[string]any{"client": workerClient, "actor_type": "agent", "agent_version": "probe"},
			"proposal": map[string]any{"output_id": "probe", "status": "complete", "recommendation": "provavel_fraude",
				"agent_confidence": 0.9, "typology": "conta_laranja", "citations_total": 3, "citations_invalid": 0, "actor_client": workerClient},
			"case": map[string]any{"status": "open", "assignee": nil, "segment": "varejo", "amount_cents": 100, "settled": true,
				"med_status": nil, "decision": "APPROVED_FLAGGED", "score": 0.05},
			"evidence": map[string]any{"key_age_days": 2, "dest_flagged": false, "recipient_distinct_senders_24h": 4,
				"recipient_fraud_cases": 0, "payee_seen_before": false, "device_seen_before": true, "device_peers": 0, "amount_vs_avg": 1},
		},
	}
}

// AutonomiaConfig é o formato do data.config de med.autonomia.
type AutonomiaConfig struct {
	Habilitado        *bool              `json:"med_automatico_habilitado"`
	Clientes          []string           `json:"clientes_autorizados"`
	LimiteValor       map[string]int64   `json:"limite_valor_centavos"`
	LimiteDiario      *int               `json:"limite_diario"`
	ConfiancaMinima   *float64           `json:"confianca_minima"`
	ConfiancaAgente   *float64           `json:"confianca_agente_minima"`
	EvidenciasMinimas *int               `json:"evidencias_minimas"`
	EvidenciasTotal   *int               `json:"evidencias_para_confianca_total"`
	CitacoesMinimas   *int               `json:"citacoes_minimas"`
	Pesos             map[string]float64 `json:"pesos"`
	Sinais            map[string]float64 `json:"sinais"`
	Tipologias        []string           `json:"tipologias_permitidas"`
}

var (
	agentTypologies = []string{"conta_laranja", "falsa_central", "account_takeover", "pequenas_em_sequencia", "recebedor_novo_madrugada", "outra"}
	signalKeys      = []string{"chave_recente_dias", "pagadores_distintos_min", "valor_atipico_vezes"}
)

func validateAutonomia(raw []byte) error {
	var c AutonomiaConfig
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return fmt.Errorf("config inválida: %w", err)
	}
	var errs []error
	req := func(ok bool, msg string) {
		if !ok {
			errs = append(errs, errors.New(msg))
		}
	}
	req(c.Habilitado != nil, "med_automatico_habilitado é obrigatório (kill switch)")
	req(len(c.Clientes) > 0, "clientes_autorizados precisa de ao menos um client")
	for _, s := range segments {
		v, ok := c.LimiteValor[s]
		req(ok && v >= 0 && v <= 100_000_000, fmt.Sprintf("limite_valor_centavos.%s obrigatório, de 0 a R$ 1 milhão", s))
	}
	for k := range c.LimiteValor {
		req(contains(segments, k), "segmento desconhecido em limite_valor_centavos: "+k)
	}
	req(c.LimiteDiario != nil && *c.LimiteDiario >= 0 && *c.LimiteDiario <= 1000, "limite_diario obrigatório, de 0 a 1000")
	unit := func(v *float64, name string) {
		req(v != nil && *v >= 0 && *v <= 1, name+" obrigatório, entre 0 e 1")
	}
	unit(c.ConfiancaMinima, "confianca_minima")
	unit(c.ConfiancaAgente, "confianca_agente_minima")
	req(c.EvidenciasMinimas != nil && *c.EvidenciasMinimas >= 0 && *c.EvidenciasMinimas <= 8, "evidencias_minimas obrigatório, de 0 a 8")
	req(c.EvidenciasTotal != nil && *c.EvidenciasTotal >= 1 && *c.EvidenciasTotal <= 8, "evidencias_para_confianca_total obrigatório, de 1 a 8")
	req(c.CitacoesMinimas != nil && *c.CitacoesMinimas >= 0 && *c.CitacoesMinimas <= 50, "citacoes_minimas obrigatório, de 0 a 50")
	a, okA := c.Pesos["agente"]
	e, okE := c.Pesos["evidencias"]
	req(okA && okE && len(c.Pesos) == 2 && a >= 0 && e >= 0 && a+e > 0.999 && a+e < 1.001,
		"pesos precisa de agente e evidencias, que somam 1")
	for _, k := range signalKeys {
		v, ok := c.Sinais[k]
		req(ok && v > 0, "sinais."+k+" obrigatório e positivo")
	}
	req(len(c.Sinais) == len(signalKeys), "sinais só aceita "+strings.Join(signalKeys, ", "))
	for _, t := range c.Tipologias {
		req(contains(agentTypologies, t), "tipologia desconhecida em tipologias_permitidas: "+t)
	}
	return errors.Join(errs...)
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
	Habilitado  *bool    `json:"habilitado,omitempty"` // kill switch do client (fase 6)
	Ferramentas []string `json:"ferramentas"`
}

var (
	mcpServers = []string{"mcp-casos", "mcp-clientes", "mcp-conhecimento", "mcp-med"}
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
