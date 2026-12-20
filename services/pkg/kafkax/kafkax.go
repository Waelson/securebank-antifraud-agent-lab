package kafkax

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"

	"github.com/waelson/securebank-antifraud-agent-lab/contracts"
)

var tracer = otel.Tracer("github.com/waelson/securebank-antifraud-agent-lab/services/pkg/kafkax")

// headerCarrier adapta os headers do Kafka ao propagador do OTel.
type headerCarrier struct{ r *kgo.Record }

func (c headerCarrier) Get(key string) string {
	for _, h := range c.r.Headers {
		if h.Key == key {
			return string(h.Value)
		}
	}
	return ""
}

func (c headerCarrier) Set(key, val string) {
	for i, h := range c.r.Headers {
		if h.Key == key {
			c.r.Headers[i].Value = []byte(val)
			return
		}
	}
	c.r.Headers = append(c.r.Headers, kgo.RecordHeader{Key: key, Value: []byte(val)})
}

func (c headerCarrier) Keys() []string {
	out := make([]string, 0, len(c.r.Headers))
	for _, h := range c.r.Headers {
		out = append(out, h.Key)
	}
	return out
}

// Inject grava o contexto de trace atual nos headers do registro.
func Inject(ctx context.Context, r *kgo.Record) {
	otel.GetTextMapPropagator().Inject(ctx, headerCarrier{r})
}

// Extract lê o contexto de trace dos headers do registro.
func Extract(ctx context.Context, r *kgo.Record) context.Context {
	return otel.GetTextMapPropagator().Extract(ctx, headerCarrier{r})
}

// InjectTraceparent grava um traceparent já serializado (ex.: o guardado na outbox).
func InjectTraceparent(r *kgo.Record, traceparent string) {
	if traceparent != "" {
		headerCarrier{r}.Set("traceparent", traceparent)
	}
}

// CurrentTraceparent serializa o contexto atual, para guardar na outbox.
func CurrentTraceparent(ctx context.Context) string {
	m := propagation.MapCarrier{}
	propagation.TraceContext{}.Inject(ctx, m)
	return m["traceparent"]
}

// Producer publica envelopes validados.
type Producer struct {
	cl        *kgo.Client
	validator *contracts.Validator
}

// NewClient cria um cliente franz-go. Opções extras (ex.: consumidor) podem ser passadas.
func NewClient(brokers []string, opts ...kgo.Opt) (*kgo.Client, error) {
	base := []kgo.Opt{
		kgo.SeedBrokers(brokers...),
		kgo.ProducerLinger(5 * time.Millisecond),
		kgo.RequiredAcks(kgo.AllISRAcks()),
		kgo.RecordRetries(10),
	}
	return kgo.NewClient(append(base, opts...)...)
}

// NewProducer cria um produtor.
func NewProducer(brokers []string) (*Producer, error) {
	v, err := contracts.DefaultValidator()
	if err != nil {
		return nil, err
	}
	cl, err := NewClient(brokers)
	if err != nil {
		return nil, err
	}
	return &Producer{cl: cl, validator: v}, nil
}

// Close fecha o cliente, esperando as mensagens pendentes.
func (p *Producer) Close() { p.cl.Close() }

// Ping confere a conexão com o cluster.
func (p *Producer) Ping(ctx context.Context) error { return p.cl.Ping(ctx) }

// Publish valida o envelope contra o schema do tópico e publica de forma síncrona, com
// um span de produtor e o traceparent nos headers.
func (p *Producer) Publish(ctx context.Context, topic, key string, env Envelope) error {
	raw, err := json.Marshal(env)
	if err != nil {
		return err
	}
	if err := p.validator.Validate(topic, raw); err != nil {
		return err
	}
	ctx, span := tracer.Start(ctx, "publish "+topic, trace.WithSpanKind(trace.SpanKindProducer),
		trace.WithAttributes(
			attribute.String("messaging.system", "kafka"),
			attribute.String("messaging.destination.name", topic),
			attribute.String("messaging.message.id", env.EventID),
			attribute.String("event.type", env.EventType),
		))
	defer span.End()
	rec := &kgo.Record{Topic: topic, Key: []byte(key), Value: raw}
	Inject(ctx, rec)
	if err := p.cl.ProduceSync(ctx, rec).FirstErr(); err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
		return fmt.Errorf("kafka: publicar em %s: %w", topic, err)
	}
	return nil
}

// PublishRaw publica bytes sem validação (usado pela DLQ e pelo relay da outbox, que já
// validou ao gravar).
func (p *Producer) PublishRaw(ctx context.Context, rec *kgo.Record) error {
	return p.cl.ProduceSync(ctx, rec).FirstErr()
}

// Message é o que o handler do consumidor recebe.
type Message struct {
	Record   *kgo.Record
	Envelope Envelope
	Raw      []byte
}

// ErrInvalid marca um evento que não passou no schema; vai para a DLQ, sem nova tentativa.
var ErrInvalid = errors.New("evento inválido")

// Handler processa uma mensagem. Erro não marcado com ErrInvalid é tentado de novo.
type Handler func(ctx context.Context, m Message) error

// ConsumerConfig configura o consumidor.
type ConsumerConfig struct {
	Brokers      []string
	Group        string
	Topics       []string
	TopicsRegex  bool   // Topics são expressões regulares
	DLQTopic     string // destino dos eventos inválidos (opcional)
	MaxRetries   int    // padrão 5
	ResetToStart bool   // grupo novo começa do início do tópico
}

// Consumer consome um grupo e só faz commit do offset depois que o handler termina.
type Consumer struct {
	cfg       ConsumerConfig
	cl        *kgo.Client
	validator *contracts.Validator
}

// NewConsumer cria o consumidor.
func NewConsumer(cfg ConsumerConfig) (*Consumer, error) {
	if cfg.MaxRetries == 0 {
		cfg.MaxRetries = 5
	}
	v, err := contracts.DefaultValidator()
	if err != nil {
		return nil, err
	}
	opts := []kgo.Opt{
		kgo.ConsumerGroup(cfg.Group),
		kgo.ConsumeTopics(cfg.Topics...),
		kgo.DisableAutoCommit(),
		kgo.BlockRebalanceOnPoll(),
		kgo.MetadataMaxAge(10 * time.Second), // enxerga tópicos novos que casem com o regex
	}
	if cfg.TopicsRegex {
		opts = append(opts, kgo.ConsumeRegex())
	}
	if cfg.ResetToStart {
		opts = append(opts, kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()))
	}
	cl, err := NewClient(cfg.Brokers, opts...)
	if err != nil {
		return nil, err
	}
	return &Consumer{cfg: cfg, cl: cl, validator: v}, nil
}

// Ping confere a conexão.
func (c *Consumer) Ping(ctx context.Context) error { return c.cl.Ping(ctx) }

// Close sai do grupo.
func (c *Consumer) Close() { c.cl.Close() }

// Run consome até o contexto ser cancelado.
func (c *Consumer) Run(ctx context.Context, h Handler) error {
	for {
		fetches := c.cl.PollFetches(ctx)
		if fetches.IsClientClosed() || ctx.Err() != nil {
			c.cl.AllowRebalance()
			return ctx.Err()
		}
		fetches.EachError(func(t string, p int32, err error) {
			slog.Error("kafka: erro de fetch", "topico", t, "particao", p, "erro", err)
		})
		var stop error
		fetches.EachRecord(func(r *kgo.Record) {
			if stop != nil {
				return
			}
			stop = c.handle(ctx, r, h)
		})
		if stop != nil {
			c.cl.AllowRebalance()
			return stop
		}
		if err := c.cl.CommitUncommittedOffsets(ctx); err != nil {
			slog.Error("kafka: commit falhou", "erro", err)
		}
		c.cl.AllowRebalance()
	}
}

func (c *Consumer) handle(ctx context.Context, r *kgo.Record, h Handler) error {
	pctx := Extract(ctx, r)
	sctx, span := tracer.Start(pctx, "consume "+r.Topic, trace.WithSpanKind(trace.SpanKindConsumer),
		trace.WithAttributes(
			attribute.String("messaging.system", "kafka"),
			attribute.String("messaging.destination.name", r.Topic),
			attribute.String("messaging.consumer.group.name", c.cfg.Group),
			attribute.Int("messaging.destination.partition.id", int(r.Partition)),
			attribute.Int64("messaging.kafka.offset", r.Offset),
		))
	defer span.End()

	var env Envelope
	err := c.validator.Validate(r.Topic, r.Value)
	if err == nil {
		err = json.Unmarshal(r.Value, &env)
	}
	if err != nil {
		err = fmt.Errorf("%w: %v", ErrInvalid, err)
	} else {
		span.SetAttributes(attribute.String("messaging.message.id", env.EventID), attribute.String("event.type", env.EventType))
		for attempt := 1; ; attempt++ {
			err = h(sctx, Message{Record: r, Envelope: env, Raw: r.Value})
			if err == nil || errors.Is(err, ErrInvalid) || attempt >= c.cfg.MaxRetries {
				break
			}
			slog.Warn("kafka: handler falhou, tentando de novo", "topico", r.Topic, "offset", r.Offset, "tentativa", attempt, "erro", err)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(attempt) * 500 * time.Millisecond):
			}
		}
	}
	if err == nil {
		return nil
	}
	span.RecordError(err)
	span.SetStatus(codes.Error, err.Error())
	if c.cfg.DLQTopic == "" {
		return fmt.Errorf("kafka: %s/%d@%d: %w", r.Topic, r.Partition, r.Offset, err)
	}
	slog.Error("kafka: enviando para a DLQ", "topico", r.Topic, "offset", r.Offset, "erro", err)
	dlq := &kgo.Record{Topic: c.cfg.DLQTopic, Key: r.Key, Value: r.Value, Headers: append([]kgo.RecordHeader{
		{Key: "dlq.source.topic", Value: []byte(r.Topic)},
		{Key: "dlq.source.partition", Value: []byte(fmt.Sprint(r.Partition))},
		{Key: "dlq.source.offset", Value: []byte(fmt.Sprint(r.Offset))},
		{Key: "dlq.error", Value: []byte(err.Error())},
	}, r.Headers...)}
	if perr := c.cl.ProduceSync(sctx, dlq).FirstErr(); perr != nil {
		return fmt.Errorf("kafka: DLQ: %w", perr)
	}
	return nil
}
