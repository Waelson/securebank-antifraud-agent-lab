// Package auth valida localmente os JWT emitidos pelo Keycloak, com as chaves públicas
// do endpoint JWKS em cache. Nenhuma requisição chama o Keycloak: só a atualização das
// chaves. Confere assinatura, iss, aud, exp e os roles exigidos pela rota.
//
// Quem decide o que cada um pode fazer é o OPA (pacote opax). Este pacote só responde
// "quem é" e barra tokens inválidos.
package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/MicahParks/keyfunc/v3"
	"github.com/golang-jwt/jwt/v5"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/httpx"
)

// Config descreve o emissor e a audiência que a API exige.
type Config struct {
	// Issuer é o iss esperado, igual para navegador e containers
	// (ex.: http://keycloak.localhost:8080/realms/securebank).
	Issuer string
	// JWKSURL é o endpoint das chaves. Se vazio, usa Issuer + /protocol/openid-connect/certs.
	JWKSURL string
	// Audience é o aud que esta API exige (ex.: api-auditoria).
	Audience string
	// Leeway tolera diferença de relógio.
	Leeway time.Duration
}

// Claims são os campos do token usados pela solução.
type Claims struct {
	jwt.RegisteredClaims
	AuthorizedParty   string `json:"azp"`
	PreferredUsername string `json:"preferred_username"`
	Scope             string `json:"scope"`
	RealmAccess       struct {
		Roles []string `json:"roles"`
	} `json:"realm_access"`
	// ActorType vem de um mapper do Keycloak: human, agent ou service.
	ActorType string `json:"actor_type"`
	Tenant    string `json:"tenant"`
	// Segments vem do atributo segmentos_permitidos do usuário (ABAC no OPA).
	Segments []string `json:"segmentos_permitidos"`
	// AuthTime é o momento do último login com MFA (mapper do Keycloak). O step-up de MFA
	// renova esse valor; as ações críticas exigem que seja recente.
	AuthTime int64 `json:"auth_time"`
	// Act é o ator delegado no token exchange (RFC 8693).
	Act *struct {
		Sub string `json:"sub"`
	} `json:"act,omitempty"`
}

// HasRole diz se o token traz o realm role.
func (c *Claims) HasRole(role string) bool { return slices.Contains(c.RealmAccess.Roles, role) }

// MFAAge devolve há quantos segundos foi o último login com MFA, ou nil se o token não
// traz auth_time (tokens de serviço).
func (c *Claims) MFAAge(now time.Time) *int64 {
	if c.AuthTime <= 0 {
		return nil
	}
	age := now.Unix() - c.AuthTime
	return &age
}

// Username devolve o preferred_username, ou o sub quando não há.
func (c *Claims) Username() string {
	if c.PreferredUsername != "" {
		return c.PreferredUsername
	}
	return c.Subject
}

// HasScope diz se o token traz o escopo OAuth.
func (c *Claims) HasScope(s string) bool { return slices.Contains(strings.Fields(c.Scope), s) }

// Verifier valida tokens.
type Verifier struct {
	cfg    Config
	kf     keyfunc.Keyfunc
	parser *jwt.Parser
}

// NewVerifier começa a buscar as chaves do JWKS em segundo plano. Se o Keycloak ainda
// não estiver no ar, as chaves são buscadas de novo na primeira validação.
func NewVerifier(ctx context.Context, cfg Config) (*Verifier, error) {
	if cfg.Issuer == "" || cfg.Audience == "" {
		return nil, errors.New("auth: Issuer e Audience são obrigatórios")
	}
	if cfg.JWKSURL == "" {
		cfg.JWKSURL = strings.TrimRight(cfg.Issuer, "/") + "/protocol/openid-connect/certs"
	}
	if cfg.Leeway == 0 {
		cfg.Leeway = 30 * time.Second
	}
	kf, err := keyfunc.NewDefaultCtx(ctx, []string{cfg.JWKSURL})
	if err != nil {
		return nil, fmt.Errorf("auth: jwks: %w", err)
	}
	return newVerifier(cfg, kf), nil
}

// NewVerifierWithKeyfunc permite testes com chaves locais.
func NewVerifierWithKeyfunc(cfg Config, kf keyfunc.Keyfunc) *Verifier { return newVerifier(cfg, kf) }

func newVerifier(cfg Config, kf keyfunc.Keyfunc) *Verifier {
	return &Verifier{
		cfg: cfg,
		kf:  kf,
		parser: jwt.NewParser(
			jwt.WithValidMethods([]string{"RS256", "PS256", "ES256"}),
			jwt.WithIssuer(cfg.Issuer),
			jwt.WithAudience(cfg.Audience),
			jwt.WithExpirationRequired(),
			jwt.WithLeeway(cfg.Leeway),
		),
	}
}

// Verify valida o token cru (sem "Bearer ").
func (v *Verifier) Verify(raw string) (*Claims, error) {
	c := &Claims{}
	if _, err := v.parser.ParseWithClaims(raw, c, v.kf.Keyfunc); err != nil {
		return nil, err
	}
	return c, nil
}

type ctxKey struct{}

// FromContext devolve as claims validadas pela Middleware.
func FromContext(ctx context.Context) (*Claims, bool) {
	c, ok := ctx.Value(ctxKey{}).(*Claims)
	return c, ok
}

// Middleware exige um Bearer token válido e, se informados, ao menos um dos roles.
// Sem token ou com token inválido: 401. Token válido sem o role: 403.
func (v *Verifier) Middleware(anyOfRoles ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			span := trace.SpanFromContext(r.Context())
			h := r.Header.Get("Authorization")
			raw, ok := strings.CutPrefix(h, "Bearer ")
			if !ok || raw == "" {
				span.SetAttributes(attribute.String("auth.result", "missing_token"))
				w.Header().Set("WWW-Authenticate", `Bearer realm="securebank"`)
				httpx.Error(w, http.StatusUnauthorized, "unauthorized", "token Bearer ausente")
				return
			}
			c, err := v.Verify(raw)
			if err != nil {
				span.SetAttributes(attribute.String("auth.result", "invalid_token"))
				w.Header().Set("WWW-Authenticate", `Bearer realm="securebank", error="invalid_token"`)
				httpx.Error(w, http.StatusUnauthorized, "invalid_token", "token inválido: "+err.Error())
				return
			}
			span.SetAttributes(
				attribute.String("auth.result", "ok"),
				attribute.String("enduser.azp", c.AuthorizedParty),
				attribute.String("actor.type", c.ActorType),
			)
			if len(anyOfRoles) > 0 && !slices.ContainsFunc(anyOfRoles, c.HasRole) {
				span.SetAttributes(attribute.String("auth.result", "forbidden"))
				httpx.Error(w, http.StatusForbidden, "forbidden", "papel exigido: "+strings.Join(anyOfRoles, " ou "))
				return
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, c)))
		})
	}
}
