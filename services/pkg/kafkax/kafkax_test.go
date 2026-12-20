package kafkax

import (
	"context"
	"testing"

	"github.com/twmb/franz-go/pkg/kgo"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"

	"github.com/waelson/securebank-antifraud-agent-lab/contracts"
)

func TestTraceparentRoundTrip(t *testing.T) {
	otel.SetTextMapPropagator(propagation.TraceContext{})
	tp := sdktrace.NewTracerProvider()
	ctx, span := tp.Tracer("t").Start(context.Background(), "x")
	defer span.End()

	rec := &kgo.Record{}
	Inject(ctx, rec)
	got := trace.SpanContextFromContext(Extract(context.Background(), rec))
	if got.TraceID() != span.SpanContext().TraceID() {
		t.Fatalf("trace_id perdido: %s != %s", got.TraceID(), span.SpanContext().TraceID())
	}

	// O traceparent guardado na outbox reconstrói o mesmo trace no relay.
	rec2 := &kgo.Record{}
	InjectTraceparent(rec2, CurrentTraceparent(ctx))
	if trace.SpanContextFromContext(Extract(context.Background(), rec2)).TraceID() != span.SpanContext().TraceID() {
		t.Fatal("traceparent da outbox não reconstrói o trace")
	}
}

func TestNewEnvelopeIsValid(t *testing.T) {
	tp := sdktrace.NewTracerProvider()
	ctx, span := tp.Tracer("t").Start(context.Background(), "x")
	defer span.End()
	env, err := NewEnvelope(ctx, "platform.smoke_test", "1.0", "teste", map[string]string{"message": "oi"})
	if err != nil {
		t.Fatal(err)
	}
	v, err := contracts.DefaultValidator()
	if err != nil {
		t.Fatal(err)
	}
	if err := v.ValidateValue("platform.smoke_test", env); err != nil {
		t.Fatal(err)
	}
	env.Data = []byte(`{"message":"oi","cpf":"123"}`)
	if err := v.ValidateValue("platform.smoke_test", env); err == nil {
		t.Fatal("campo fora do schema deveria ser rejeitado")
	}
}
