package opax

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"time"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/bundle"
)

// Algoritmo e id da chave de assinatura dos bundles do laboratório. A chave (HMAC) vem do
// Vault: o bundle-server assina, e só os serviços que têm a chave confiam no bundle.
const (
	SigningAlg   = "HS256"
	SigningKeyID = "securebank-lab"
)

// DenyAll é a política carregada antes do primeiro bundle: tudo negado, com o motivo.
func DenyAll(pkg string) Policy {
	return Policy{
		Package:  pkg,
		Revision: "nenhum-bundle",
		Modules: map[string]string{"deny_all.rego": fmt.Sprintf(`package %s
import rego.v1
default allow := false
deny contains "política ainda não carregada do bundle-server"
`, pkg)},
	}
}

// Build monta um bundle OPA (tar.gz com .manifest e .signatures.json) com os módulos Rego
// e o data.config, assinado com a chave. Usado pelo bundle-server.
func Build(w io.Writer, revision string, roots []string, modules map[string]string, config map[string]any, key string) error {
	names := make([]string, 0, len(modules))
	for n := range modules {
		names = append(names, n)
	}
	sort.Strings(names)
	b := bundle.Bundle{
		Manifest: bundle.Manifest{Revision: revision, Roots: &roots},
		Data:     map[string]any{"config": config},
	}
	for _, n := range names {
		src := modules[n]
		parsed, err := ast.ParseModuleWithOpts("/"+n, src, ast.ParserOptions{RegoVersion: ast.RegoV1})
		if err != nil {
			return fmt.Errorf("opa: %s: %w", n, err)
		}
		b.Modules = append(b.Modules, bundle.ModuleFile{URL: "/" + n, Path: "/" + n, Raw: []byte(src), Parsed: parsed})
	}
	if err := b.GenerateSignature(bundle.NewSigningConfig(key, SigningAlg, ""), SigningKeyID, false); err != nil {
		return fmt.Errorf("opa: assinar bundle: %w", err)
	}
	return bundle.NewWriter(w).Write(b)
}

// ReadBundle lê e verifica a assinatura de um bundle e o converte em Policy.
func ReadBundle(r io.Reader, pkg, key string) (Policy, error) {
	vc := bundle.NewVerificationConfig(map[string]*bundle.KeyConfig{
		SigningKeyID: {Key: key, Algorithm: SigningAlg},
	}, SigningKeyID, "", nil)
	b, err := bundle.NewReader(r).WithBundleVerificationConfig(vc).WithSizeLimitBytes(4 << 20).Read()
	if err != nil {
		return Policy{}, fmt.Errorf("opa: bundle inválido ou com assinatura que não confere: %w", err)
	}
	p := Policy{Package: pkg, Revision: b.Manifest.Revision, Modules: map[string]string{}, Data: b.Data}
	for _, m := range b.Modules {
		p.Modules[m.Path] = string(m.Raw)
	}
	if len(p.Modules) == 0 {
		return Policy{}, errors.New("opa: bundle sem módulos Rego")
	}
	return p, nil
}

// BundleSource descreve de onde o serviço baixa o bundle.
type BundleSource struct {
	URL      string        // ex.: http://politicas:8080/bundles/analista.tar.gz
	HTTP     *http.Client  // com token de serviço (audiência api-politicas)
	Key      string        // chave HMAC lida do Vault
	Interval time.Duration // padrão 5 s
}

// Revision devolve a revisão do bundle em uso.
func (e *Engine) Revision() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.revision
}

// Loaded diz se algum bundle já foi carregado (usado no /readyz).
func (e *Engine) Loaded() bool { return e.Revision() != "nenhum-bundle" && e.Revision() != "" }

// Follow baixa o bundle a cada Interval (com If-None-Match, o servidor responde 304
// quando nada mudou) e troca a política em memória, sem reiniciar o serviço. Um bundle
// inválido, mal assinado ou que não compila é ignorado: a política anterior continua.
func (e *Engine) Follow(ctx context.Context, src BundleSource) error {
	if src.Interval == 0 {
		src.Interval = 5 * time.Second
	}
	etag := ""
	for {
		next, err := e.fetch(ctx, src, etag)
		if err != nil {
			slog.Warn("opa: bundle não atualizado", "url", src.URL, "erro", err)
		} else if next != etag {
			slog.Info("opa: política carregada", "pacote", e.pkg, "revisao", e.Revision())
			etag = next
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(src.Interval):
		}
	}
}

func (e *Engine) fetch(ctx context.Context, src BundleSource, etag string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src.URL, nil)
	if err != nil {
		return etag, err
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	resp, err := src.HTTP.Do(req)
	if err != nil {
		return etag, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNotModified:
		return etag, nil
	case http.StatusOK:
	default:
		return etag, fmt.Errorf("status %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return etag, err
	}
	p, err := ReadBundle(bytes.NewReader(raw), e.pkg, src.Key)
	if err != nil {
		return etag, err
	}
	if err := e.Load(ctx, p); err != nil {
		return etag, err
	}
	return resp.Header.Get("ETag"), nil
}
