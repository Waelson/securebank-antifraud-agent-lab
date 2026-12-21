// Pseudonimizador (fase 5): troca CPF, nome, conta, chave PIX, aparelho e IDs de cliente e
// de transferência por tokens antes que qualquer dado chegue ao agente (e, por ele, à OpenAI
// e ao Langfuse). O caminho de volta fica no Vault (secret/pseudonimizador/mapa/<token>).
//
//	pseudonimizador serve
//	  POST /pseudonymize  só os servidores MCP (PSEUDO_CLIENTS)
//	  POST /reidentify    só a API de casos (REIDENTIFY_CLIENTS), para mostrar ao analista
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/auth"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/config"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/httpx"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/otelx"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/svcx"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/vaultx"
)

const (
	serviceName = "pseudonimizador"
	version     = "0.5.0"
)

func main() {
	svcx.Main(serviceName, map[string]svcx.Command{"serve": serve})
}

// vaultMapa grava cada token num segredo próprio do KV (o AppRole do pseudonimizador é o
// único com permissão de escrita em secret/pseudonimizador/mapa/*).
type vaultMapa struct {
	vc     *vaultx.Client
	prefix string
}

func (m *vaultMapa) Put(ctx context.Context, tok, kind, value string) error {
	return m.vc.PutKV(ctx, m.prefix+tok, map[string]string{"tipo": kind, "valor": value})
}

func (m *vaultMapa) Get(ctx context.Context, tok string) (string, string, error) {
	s, err := m.vc.KV(ctx, m.prefix+tok)
	if err != nil {
		return "", "", err
	}
	return s["tipo"], s["valor"], nil
}

func serve(ctx context.Context) error {
	shutdown, err := otelx.Setup(ctx, serviceName, version)
	if err != nil {
		return err
	}
	defer func() {
		c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = shutdown(c)
	}()
	vc, err := svcx.VaultLogin(ctx)
	if err != nil {
		return err
	}
	key, err := vc.KV(ctx, config.String("VAULT_KEY_SECRET", "pseudonimizador/chave"))
	if err != nil {
		return err
	}
	if len(key["key"]) < 32 {
		return errors.New("chave do pseudonimizador ausente ou curta (secret/pseudonimizador/chave)")
	}
	verifier, err := auth.NewVerifier(ctx, auth.Config{Issuer: config.MustString("OIDC_ISSUER"),
		JWKSURL: config.String("OIDC_JWKS_URL", ""), Audience: config.String("OIDC_AUDIENCE", "api-pseudonimizador")})
	if err != nil {
		return err
	}
	api := &API{
		T:          NewTokenizer([]byte(key["key"]), &vaultMapa{vc: vc, prefix: "pseudonimizador/mapa/"}, 0),
		Pseudo:     config.List("PSEUDO_CLIENTS", []string{"mcp-casos", "mcp-clientes"}),
		Reidentify: config.List("REIDENTIFY_CLIENTS", []string{"casos"}),
	}
	mux := http.NewServeMux()
	httpx.Health(mux, nil)
	api.Register(mux, verifier)
	srv := &http.Server{Addr: config.String("HTTP_ADDR", ":8080"), Handler: otelx.HTTPHandler(mux, serviceName),
		ReadHeaderTimeout: 5 * time.Second}
	return svcx.Serve(ctx, srv)
}

// API do pseudonimizador.
type API struct {
	T          *Tokenizer
	Pseudo     []string // clients que pseudonimizam
	Reidentify []string // clients que podem desfazer
}

func (a *API) Register(mux *http.ServeMux, v *auth.Verifier) {
	mux.Handle("POST /pseudonymize", v.Middleware()(a.only(a.Pseudo, a.pseudonymize)))
	mux.Handle("POST /reidentify", v.Middleware()(a.only(a.Reidentify, a.reidentify)))
}

func (a *API) only(clients []string, h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, _ := auth.FromContext(r.Context())
		if !slices.Contains(clients, c.AuthorizedParty) {
			httpx.Error(w, http.StatusForbidden, "forbidden", "client sem permissão: "+c.AuthorizedParty)
			return
		}
		h(w, r)
	})
}

type item struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

func (a *API) pseudonymize(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Items []item `json:"items"`
	}
	if !httpx.DecodeJSON(w, r, &req, 256<<10) {
		return
	}
	if len(req.Items) == 0 || len(req.Items) > 500 {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "items: de 1 a 500")
		return
	}
	tokens := make([]string, len(req.Items))
	for i, it := range req.Items {
		if it.Value == "" || len(it.Value) > 256 {
			httpx.Error(w, http.StatusBadRequest, "invalid_request", "value: de 1 a 256 caracteres")
			return
		}
		tok, err := a.T.Pseudonymize(r.Context(), it.Kind, it.Value)
		if errors.Is(err, errKind) {
			httpx.Error(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		if err != nil {
			slog.Error("pseudonimizar", "erro", err)
			httpx.Error(w, http.StatusServiceUnavailable, "vault_unavailable", "não foi possível gravar o mapa no Vault")
			return
		}
		tokens[i] = tok
	}
	trace.SpanFromContext(r.Context()).SetAttributes(attribute.Int("pseudo.items", len(tokens)))
	httpx.JSON(w, http.StatusOK, map[string]any{"tokens": tokens})
}

var tokenRe = regexp.MustCompile(`^(CLI|CTA|CHV|APA|TRF|NOM|CPF)_[a-z2-7]{10}$`)

func (a *API) reidentify(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Tokens []string `json:"tokens"`
	}
	if !httpx.DecodeJSON(w, r, &req, 64<<10) {
		return
	}
	if len(req.Tokens) > 500 {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "no máximo 500 tokens")
		return
	}
	out := map[string]item{}
	unknown := []string{}
	for _, tok := range req.Tokens {
		if !tokenRe.MatchString(tok) {
			unknown = append(unknown, tok)
			continue
		}
		kind, value, err := a.T.Reidentify(r.Context(), tok)
		if err != nil {
			unknown = append(unknown, tok)
			continue
		}
		out[tok] = item{Kind: kind, Value: value}
	}
	c, _ := auth.FromContext(r.Context())
	slog.Info("reidentificação", "client", c.AuthorizedParty, "tokens", len(out), "desconhecidos", len(unknown))
	httpx.JSON(w, http.StatusOK, map[string]any{"values": out, "unknown": unknown})
}
