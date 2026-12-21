package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

// Scorer é o serviço de inferência (Python, FastAPI).
type Scorer interface {
	// explainMin: score a partir do qual a inferência calcula os motivos (TreeSHAP).
	Score(ctx context.Context, request json.RawMessage, st State, explainMin float64) (MLResult, error)
}

// MLResult é a resposta do POST /score (contracts/openapi/ml-inferencia.openapi.yaml).
type MLResult struct {
	Score        float64  `json:"score"`
	Reasons      []Reason `json:"reasons"`
	ModelVersion string   `json:"model_version"`
	Shadow       *struct {
		Score        float64 `json:"score"`
		ModelVersion string  `json:"model_version"`
	} `json:"shadow"`
	LatencyMs float64 `json:"latency_ms"`
}

// MLClient chama a inferência com o token de serviço do client "antifraude".
type MLClient struct {
	URL  string
	HTTP *http.Client
}

func (c *MLClient) Score(ctx context.Context, request json.RawMessage, st State, explainMin float64) (MLResult, error) {
	body, _ := json.Marshal(map[string]any{"request": request, "state": st, "explain_min_score": explainMin})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL+"/score", bytes.NewReader(body))
	if err != nil {
		return MLResult{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return MLResult{}, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		return MLResult{}, fmt.Errorf("inferência: %d %.200s", resp.StatusCode, raw)
	}
	var r MLResult
	if err := json.Unmarshal(raw, &r); err != nil {
		return MLResult{}, err
	}
	if r.Score < 0 || r.Score > 1 || r.ModelVersion == "" {
		return MLResult{}, fmt.Errorf("inferência: resposta fora do contrato")
	}
	if r.Reasons == nil {
		r.Reasons = []Reason{}
	}
	return r, nil
}
