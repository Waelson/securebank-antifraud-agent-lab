// contracts-init cria os tópicos do Kafka e registra os JSON Schemas no Confluent
// Schema Registry, a partir de contracts/events/topics.yaml. É idempotente: roda a cada
// subida. Um schema incompatível com a versão registrada faz o job falhar, e a subida
// para antes dos serviços de negócio.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/waelson/securebank-antifraud-agent-lab/contracts"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/config"
)

func main() {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, nil)))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if err := run(ctx); err != nil {
		slog.Error("contracts-init falhou", "erro", err)
		os.Exit(1)
	}
	slog.Info("contracts-init concluído")
}

func run(ctx context.Context) error {
	cat, err := contracts.LoadCatalog()
	if err != nil {
		return err
	}
	if _, err := contracts.NewValidator(); err != nil {
		return fmt.Errorf("schemas não compilam: %w", err)
	}
	if err := createTopics(ctx, cat); err != nil {
		return err
	}
	return registerSchemas(ctx, cat)
}

func createTopics(ctx context.Context, cat *contracts.Catalog) error {
	cl, err := kgo.NewClient(kgo.SeedBrokers(config.List("KAFKA_BROKERS", []string{"kafka:9092"})...))
	if err != nil {
		return err
	}
	defer cl.Close()
	adm := kadm.NewClient(cl)

	var existing kadm.TopicDetails
	for attempt := 1; ; attempt++ {
		existing, err = adm.ListTopics(ctx)
		if err == nil {
			break
		}
		if attempt >= 30 {
			return fmt.Errorf("kafka indisponível: %w", err)
		}
		time.Sleep(2 * time.Second)
	}
	for _, t := range cat.Topics {
		if existing.Has(t.Name) {
			slog.Info("tópico já existe", "topico", t.Name)
			continue
		}
		res, err := adm.CreateTopic(ctx, t.Partitions, 1, map[string]*string{
			"cleanup.policy": ptr("delete"),
			"retention.ms":   ptr(fmt.Sprint((90 * 24 * time.Hour).Milliseconds())), // retenção do laboratório
		}, t.Name)
		if err == nil {
			err = res.Err
		}
		if err != nil && !strings.Contains(err.Error(), "TOPIC_ALREADY_EXISTS") {
			return fmt.Errorf("criar %s: %w", t.Name, err)
		}
		slog.Info("tópico criado", "topico", t.Name, "particoes", t.Partitions)
	}
	return nil
}

func ptr(s string) *string { return &s }

type srClient struct {
	base string
	http *http.Client
}

func (c *srClient) do(ctx context.Context, method, path string, body any, out any) (int, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/vnd.schemaregistry.v1+json")
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("%s %s: %d %s", method, path, resp.StatusCode, raw)
	}
	if out != nil {
		return resp.StatusCode, json.Unmarshal(raw, out)
	}
	return resp.StatusCode, nil
}

type reference struct {
	Name    string `json:"name"`
	Subject string `json:"subject"`
	Version int    `json:"version"`
}

// register registra (ou reencontra) o schema e devolve a versão.
func (c *srClient) register(ctx context.Context, subject, schema string, refs []reference) (int, error) {
	if _, err := c.do(ctx, http.MethodPut, "/config/"+subject, map[string]string{"compatibility": "BACKWARD"}, nil); err != nil {
		return 0, err
	}
	body := map[string]any{"schemaType": "JSON", "schema": schema}
	if len(refs) > 0 {
		body["references"] = refs
	}
	var reg struct {
		ID int `json:"id"`
	}
	if status, err := c.do(ctx, http.MethodPost, "/subjects/"+subject+"/versions", body, &reg); err != nil {
		if status == http.StatusConflict {
			return 0, fmt.Errorf("schema de %s é incompatível com a versão registrada (BACKWARD). "+
				"Mudança incompatível pede um tópico novo (.v2): %w", subject, err)
		}
		return 0, err
	}
	var ver struct {
		Version int `json:"version"`
	}
	if _, err := c.do(ctx, http.MethodPost, "/subjects/"+subject, body, &ver); err != nil {
		return 0, err
	}
	slog.Info("schema registrado", "subject", subject, "id", reg.ID, "versao", ver.Version)
	return ver.Version, nil
}

func registerSchemas(ctx context.Context, cat *contracts.Catalog) error {
	c := &srClient{base: strings.TrimRight(config.String("SCHEMA_REGISTRY_URL", "http://schema-registry:8081"), "/"),
		http: &http.Client{Timeout: 10 * time.Second}}
	for attempt := 1; ; attempt++ {
		_, err := c.do(ctx, http.MethodGet, "/subjects", nil, nil)
		if err == nil {
			break
		}
		if attempt >= 30 {
			return fmt.Errorf("schema registry indisponível: %w", err)
		}
		time.Sleep(2 * time.Second)
	}
	efs := contracts.EventsFS()
	envRaw, err := fs.ReadFile(efs, cat.Envelope)
	if err != nil {
		return err
	}
	envVersion, err := c.register(ctx, "envelope", string(envRaw), nil)
	if err != nil {
		return err
	}
	var errs []error
	for _, t := range cat.Topics {
		if t.Schema == nil {
			continue
		}
		raw, err := fs.ReadFile(efs, *t.Schema)
		if err != nil {
			return err
		}
		_, err = c.register(ctx, t.Name+"-value", string(raw), []reference{
			{Name: cat.Envelope, Subject: "envelope", Version: envVersion},
		})
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}
