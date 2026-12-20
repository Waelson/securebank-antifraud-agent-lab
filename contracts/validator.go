package contracts

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"strings"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

const baseURL = "https://securebank.local/contracts/events/"

// Validator valida eventos contra o envelope e contra o schema do tópico.
type Validator struct {
	envelope *jsonschema.Schema
	byTopic  map[string]*jsonschema.Schema
}

var (
	defaultOnce sync.Once
	defaultVal  *Validator
	defaultErr  error
)

// DefaultValidator compila os schemas embutidos uma única vez.
func DefaultValidator() (*Validator, error) {
	defaultOnce.Do(func() { defaultVal, defaultErr = NewValidator() })
	return defaultVal, defaultErr
}

// NewValidator compila todos os schemas do catálogo.
func NewValidator() (*Validator, error) {
	cat, err := LoadCatalog()
	if err != nil {
		return nil, err
	}
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	efs := EventsFS()
	entries, err := fs.ReadDir(efs, ".")
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		raw, err := fs.ReadFile(efs, e.Name())
		if err != nil {
			return nil, err
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		if err := c.AddResource(baseURL+e.Name(), doc); err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
	}
	v := &Validator{byTopic: map[string]*jsonschema.Schema{}}
	if v.envelope, err = c.Compile(baseURL + cat.Envelope); err != nil {
		return nil, fmt.Errorf("envelope: %w", err)
	}
	for _, t := range cat.Topics {
		if t.Schema == nil {
			continue
		}
		s, err := c.Compile(baseURL + *t.Schema)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", t.Name, err)
		}
		v.byTopic[t.Name] = s
	}
	return v, nil
}

// Validate valida o JSON de um evento publicado no tópico informado. Tópicos sem schema
// próprio ainda são validados contra o envelope comum.
func (v *Validator) Validate(topic string, raw []byte) error {
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("evento não é JSON válido: %w", err)
	}
	s := v.envelope
	if ts, ok := v.byTopic[topic]; ok {
		s = ts
	}
	if err := s.Validate(inst); err != nil {
		return fmt.Errorf("evento inválido para %s: %w", topic, err)
	}
	return nil
}

// ValidateValue serializa e valida um valor Go.
func (v *Validator) ValidateValue(topic string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return v.Validate(topic, raw)
}
