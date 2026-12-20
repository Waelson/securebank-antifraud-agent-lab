package otelx

import (
	"context"
	"testing"
	"time"
)

// Setup não pode falhar só por montar o resource (ex.: conflito de schema URL do semconv).
func TestSetup(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	shutdown, err := Setup(ctx, "teste", "0.0.0")
	if err != nil {
		t.Fatal(err)
	}
	_ = shutdown(ctx)
}
