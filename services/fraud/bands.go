package main

import (
	_ "embed"
	"encoding/json"
	"fmt"
)

//go:embed bands.json
var bandsJSON []byte

// Band são os cortes de um segmento, sobre o score calibrado (probabilidade de fraude).
type Band struct {
	Flag   float64 `json:"flag"`
	StepUp float64 `json:"step_up"`
	Block  float64 `json:"block"`
}

// Bands é a política de faixas versionada (bands.json, revisada por gente: o treino só
// propõe os cortes, em reports/faixas-propostas.json no MLflow).
type Bands struct {
	PolicyVersion string          `json:"policy_version"`
	Segments      map[string]Band `json:"segments"`
}

func LoadBands(raw []byte) (*Bands, error) {
	if raw == nil {
		raw = bandsJSON
	}
	var b Bands
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, err
	}
	for _, s := range []string{"varejo", "alta_renda", "pj"} {
		band, ok := b.Segments[s]
		if !ok || !(0 <= band.Flag && band.Flag < band.StepUp && band.StepUp < band.Block && band.Block <= 1) {
			return nil, fmt.Errorf("faixas: segmento %s ausente ou fora de ordem", s)
		}
	}
	return &b, nil
}

// For devolve os cortes do segmento (varejo quando o segmento é desconhecido).
func (b *Bands) For(segment string) Band {
	if band, ok := b.Segments[segment]; ok {
		return band
	}
	return b.Segments["varejo"]
}

// Decide aplica as faixas ao score. É a mesma regra de securebank_ml.metrics.decide, que
// o treino usa para medir alertas e recall.
func (b *Bands) Decide(segment string, score float64) string {
	band := b.For(segment)
	switch {
	case score >= band.Block:
		return "BLOCKED"
	case score >= band.StepUp:
		return "STEP_UP"
	case score >= band.Flag:
		return "APPROVED_FLAGGED"
	default:
		return "APPROVED"
	}
}
