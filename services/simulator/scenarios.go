package main

import (
	"embed"
	"fmt"
	"io/fs"
	"os"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

//go:embed scenarios/*.yaml
var scenariosFS embed.FS

// Scenario é um cenário declarativo em YAML (scenarios/*.yaml).
type Scenario struct {
	ID             string `yaml:"id" json:"id"`
	Name           string `yaml:"name" json:"name"`
	Description    string `yaml:"description" json:"description"`
	Label          string `yaml:"label" json:"label"` // fraud | legit (o rótulo esperado)
	Typology       string `yaml:"typology" json:"typology,omitempty"`
	Noise          bool   `yaml:"noise" json:"noise"`
	StepUpResponse string `yaml:"step_up_response" json:"step_up_response"` // confirm | deny | timeout
	Steps          []Step `yaml:"steps" json:"steps"`
	Source         string `yaml:"-" json:"source"`
	Transfers      int    `yaml:"-" json:"transfers_per_instance"`
}

// Step gera repeat transferências com as mesmas regras.
type Step struct {
	Repeat int `yaml:"repeat" json:"repeat"`
	Payer  struct {
		Select string `yaml:"select" json:"select"` // instance | distinct
		Pool   string `yaml:"pool" json:"pool"`     // any | vitima
	} `yaml:"payer" json:"payer"`
	Payee  string `yaml:"payee" json:"payee"` // usual | new_legit | mule | flagged
	Amount struct {
		MinCents     int64   `yaml:"min_cents" json:"min_cents,omitempty"`
		MaxCents     int64   `yaml:"max_cents" json:"max_cents,omitempty"`
		AvgFactorMin float64 `yaml:"avg_factor_min" json:"avg_factor_min,omitempty"`
		AvgFactorMax float64 `yaml:"avg_factor_max" json:"avg_factor_max,omitempty"`
	} `yaml:"amount" json:"amount"`
	Device   string `yaml:"device" json:"device"` // usual | new
	Geo      string `yaml:"geo" json:"geo"`       // usual | far
	Hour     string `yaml:"hour" json:"hour"`     // any | night | business
	Interval struct {
		MinS int `yaml:"min_s" json:"min_s"`
		MaxS int `yaml:"max_s" json:"max_s"`
	} `yaml:"interval" json:"interval"` // segundos simulados entre as transferências
}

func (s *Scenario) validate() error {
	in := func(v string, ok ...string) bool {
		for _, o := range ok {
			if v == o {
				return true
			}
		}
		return false
	}
	switch {
	case s.ID == "" || strings.ContainsAny(s.ID, " /"):
		return fmt.Errorf("id inválido %q", s.ID)
	case !in(s.Label, "fraud", "legit"):
		return fmt.Errorf("%s: label deve ser fraud ou legit", s.ID)
	case !in(s.StepUpResponse, "confirm", "deny", "timeout"):
		return fmt.Errorf("%s: step_up_response deve ser confirm, deny ou timeout", s.ID)
	case len(s.Steps) == 0:
		return fmt.Errorf("%s: sem steps", s.ID)
	}
	for i := range s.Steps {
		st := &s.Steps[i]
		if st.Repeat < 1 || st.Repeat > 100 {
			return fmt.Errorf("%s step %d: repeat entre 1 e 100", s.ID, i)
		}
		def := func(p *string, d string) {
			if *p == "" {
				*p = d
			}
		}
		def(&st.Payer.Select, "instance")
		def(&st.Payer.Pool, "any")
		def(&st.Payee, "usual")
		def(&st.Device, "usual")
		def(&st.Geo, "usual")
		def(&st.Hour, "any")
		switch {
		case !in(st.Payer.Select, "instance", "distinct"), !in(st.Payer.Pool, "any", "vitima"):
			return fmt.Errorf("%s step %d: payer inválido", s.ID, i)
		case !in(st.Payee, "usual", "new_legit", "mule", "flagged"):
			return fmt.Errorf("%s step %d: payee inválido %q", s.ID, i, st.Payee)
		case !in(st.Device, "usual", "new"), !in(st.Geo, "usual", "far"), !in(st.Hour, "any", "night", "business"):
			return fmt.Errorf("%s step %d: device, geo ou hour inválido", s.ID, i)
		case st.Amount.MaxCents < st.Amount.MinCents, st.Amount.AvgFactorMax < st.Amount.AvgFactorMin:
			return fmt.Errorf("%s step %d: amount com máximo menor que o mínimo", s.ID, i)
		case st.Amount.MaxCents == 0 && st.Amount.AvgFactorMax == 0:
			return fmt.Errorf("%s step %d: amount sem faixa", s.ID, i)
		case st.Interval.MaxS < st.Interval.MinS:
			return fmt.Errorf("%s step %d: interval com máximo menor que o mínimo", s.ID, i)
		}
		s.Transfers += st.Repeat
	}
	return nil
}

// LoadScenarios lê os cenários embutidos e, se dir não for vazio, os de dir (que
// substituem os embutidos de mesmo id).
func LoadScenarios(dir string) (map[string]*Scenario, error) {
	out := map[string]*Scenario{}
	load := func(fsys fs.FS, pattern string) error {
		files, err := fs.Glob(fsys, pattern)
		if err != nil {
			return err
		}
		for _, f := range files {
			raw, err := fs.ReadFile(fsys, f)
			if err != nil {
				return err
			}
			var s Scenario
			dec := yaml.NewDecoder(strings.NewReader(string(raw)))
			dec.KnownFields(true)
			if err := dec.Decode(&s); err != nil {
				return fmt.Errorf("%s: %w", f, err)
			}
			if err := s.validate(); err != nil {
				return fmt.Errorf("%s: %w", f, err)
			}
			s.Source = string(raw)
			out[s.ID] = &s
		}
		return nil
	}
	if err := load(scenariosFS, "scenarios/*.yaml"); err != nil {
		return nil, err
	}
	if dir != "" {
		if _, err := os.Stat(dir); err == nil {
			if err := load(os.DirFS(dir), "*.yaml"); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

func sortedScenarios(m map[string]*Scenario) []*Scenario {
	out := make([]*Scenario, 0, len(m))
	for _, s := range m {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Noise != out[j].Noise {
			return !out[i].Noise
		}
		return out[i].ID < out[j].ID
	})
	return out
}
