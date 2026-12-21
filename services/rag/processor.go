package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

// Processor é o cliente do serviço Python rag-processador: extração de texto, chunking e
// embeddings. Ele só recebe o arquivo para extrair e textos já mascarados para os chunks e
// os vetores.
type Processor struct {
	URL  string
	HTTP *http.Client // com o token de serviço do client rag-ingestao
}

type Extracted struct {
	Text     string `json:"text"`
	Pages    *int   `json:"pages"`
	Warnings []struct {
		Kind     string `json:"kind"`
		Severity string `json:"severity"`
		Rule     string `json:"rule"`
		Detail   string `json:"detail"`
		Excerpt  string `json:"excerpt"`
	} `json:"warnings"`
}

type ChunkOut struct {
	Ord  int    `json:"ord"`
	Text string `json:"text"`
}

type Embedded struct {
	Model   string      `json:"model"`
	Dims    int         `json:"dims"`
	Vectors [][]float32 `json:"vectors"`
}

func (p *Processor) post(ctx context.Context, path, ctype string, body []byte, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.URL+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", ctype)
	resp, err := p.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("rag-processador %s: %w", path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("rag-processador %s: %d %.300s", path, resp.StatusCode, raw)
	}
	return json.Unmarshal(raw, out)
}

// Extract extrai o texto do arquivo (já validado pelo tipo real).
func (p *Processor) Extract(ctx context.Context, fileType string, data []byte) (*Extracted, error) {
	var out Extracted
	err := p.post(ctx, "/extract?file_type="+fileType, "application/octet-stream", data, &out)
	return &out, err
}

// Chunk divide o texto mascarado em pedaços para indexação.
func (p *Processor) Chunk(ctx context.Context, text string) ([]ChunkOut, error) {
	body, _ := json.Marshal(map[string]any{"text": text})
	var out struct {
		Chunks []ChunkOut `json:"chunks"`
	}
	err := p.post(ctx, "/chunk", "application/json", body, &out)
	return out.Chunks, err
}

// Embed calcula os vetores. model vazio = o modelo padrão para a classificação (restrito
// nunca sai para a OpenAI: usa o modelo local).
func (p *Processor) Embed(ctx context.Context, texts []string, classification, model string) (*Embedded, error) {
	body, _ := json.Marshal(map[string]any{"texts": texts, "classification": classification, "model": model})
	var out Embedded
	if err := p.post(ctx, "/embed", "application/json", body, &out); err != nil {
		return nil, err
	}
	if len(out.Vectors) != len(texts) {
		return nil, fmt.Errorf("rag-processador /embed: %d vetores para %d textos", len(out.Vectors), len(texts))
	}
	return &out, nil
}

// vectorLiteral formata o vetor no formato de texto do pgvector ('[0.1,0.2,...]').
func vectorLiteral(v []float32) string {
	var b bytes.Buffer
	b.WriteByte('[')
	for i, x := range v {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "%g", x)
	}
	b.WriteByte(']')
	return b.String()
}
