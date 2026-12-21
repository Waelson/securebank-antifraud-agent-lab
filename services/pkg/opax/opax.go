// Package opax embute o OPA no serviço Go (biblioteca rego), sem chamada de rede.
//
// O OPA só responde "permitido ou negado, e por quê". Por convenção, todo pacote de
// política expõe:
//
//	allow  boolean
//	deny   set de strings com os motivos
//
// A política chega em bundles OPA assinados do bundle-server (bundle.go: Build, ReadBundle
// e Engine.Follow), trocada em memória sem reiniciar o serviço.
package opax

import (
	"context"
	"fmt"
	"sort"
	"sync"

	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/storage/inmem"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
)

var tracer = otel.Tracer("github.com/waelson/securebank-antifraud-agent-lab/services/pkg/opax")

// Decision é a resposta de uma avaliação.
type Decision struct {
	Allow    bool     `json:"allow"`
	Deny     []string `json:"deny"`
	Package  string   `json:"package"`
	Revision string   `json:"revision"`
	// Info é o objeto opcional "info" do pacote: valores calculados pela política que vão
	// para a auditoria (ex.: a confiança composta de med.autonomia).
	Info map[string]any `json:"info,omitempty"`
}

// Engine guarda a consulta já preparada e permite trocar a política em memória.
type Engine struct {
	mu       sync.RWMutex
	pkg      string
	revision string
	query    rego.PreparedEvalQuery
}

// Policy é o que se carrega no motor.
type Policy struct {
	Package  string            // ex.: "med.autonomia"
	Modules  map[string]string // nome do arquivo -> código Rego
	Data     map[string]any    // vira data.* (ex.: {"config": {...}})
	Revision string            // revisão do bundle, gravada na auditoria
}

// New prepara a política.
func New(ctx context.Context, p Policy) (*Engine, error) {
	e := &Engine{}
	return e, e.Load(ctx, p)
}

// Load troca a política de forma atômica. Se a nova não compilar, a anterior continua.
func (e *Engine) Load(ctx context.Context, p Policy) error {
	if p.Data == nil {
		p.Data = map[string]any{}
	}
	opts := []func(*rego.Rego){
		rego.Query("data." + p.Package),
		rego.Store(inmem.NewFromObject(p.Data)),
	}
	for name, src := range p.Modules {
		opts = append(opts, rego.Module(name, src))
	}
	q, err := rego.New(opts...).PrepareForEval(ctx)
	if err != nil {
		return fmt.Errorf("opa: compilar %s: %w", p.Package, err)
	}
	e.mu.Lock()
	e.pkg, e.revision, e.query = p.Package, p.Revision, q
	e.mu.Unlock()
	return nil
}

// Eval avalia a política com o input. Qualquer erro vira negação (falha fechada).
func (e *Engine) Eval(ctx context.Context, input any) (Decision, error) {
	e.mu.RLock()
	q, pkg, rev := e.query, e.pkg, e.revision
	e.mu.RUnlock()

	ctx, span := tracer.Start(ctx, "opa.eval "+pkg)
	defer span.End()
	d := Decision{Package: pkg, Revision: rev}

	rs, err := q.Eval(ctx, rego.EvalInput(input))
	if err != nil {
		span.RecordError(err)
		d.Deny = []string{"erro ao avaliar a política"}
		return d, err
	}
	if len(rs) == 1 && len(rs[0].Expressions) == 1 {
		if obj, ok := rs[0].Expressions[0].Value.(map[string]any); ok {
			d.Allow, _ = obj["allow"].(bool)
			if info, ok := obj["info"].(map[string]any); ok {
				d.Info = info
			}
			if deny, ok := obj["deny"].([]any); ok {
				for _, m := range deny {
					d.Deny = append(d.Deny, fmt.Sprint(m))
				}
			}
		}
	}
	sort.Strings(d.Deny)
	if len(d.Deny) > 0 {
		d.Allow = false // um motivo de negação sempre vence
	}
	span.SetAttributes(
		attribute.Bool("opa.allow", d.Allow),
		attribute.StringSlice("opa.deny", d.Deny),
		attribute.String("opa.revision", rev),
	)
	return d, nil
}
