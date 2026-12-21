// BFF (backend for frontend) das UIs: login OIDC com Authorization Code + PKCE no
// Keycloak, tokens guardados no servidor e cookie httpOnly no navegador. Serve a UI
// (arquivos estáticos) e repassa /api/* para a API com o access token do usuário.
//
// O mesmo binário serve as três UIs (simulador e análise; RAG na fase 4). Na análise, o
// BFF também faz o step-up de MFA: /auth/step-up pede ao Keycloak um novo login com o
// segundo fator (prompt=login, max_age=0) e troca os tokens da sessão; o auth_time novo
// vai no access token e é o que as APIs conferem antes das ações críticas.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"golang.org/x/oauth2"

	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/config"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/httpx"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/otelx"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/svcx"
)

const version = "0.1.0"

func main() {
	svcx.Main(config.String("OTEL_SERVICE_NAME", "bff"), map[string]svcx.Command{"serve": serve})
}

const (
	sessionCookie = "sb_session"
	flowCookie    = "sb_oidc_flow"
)

type server struct {
	oauth     *oauth2.Config
	verifier  *oidc.IDTokenVerifier
	provider  *oidc.Provider
	sessions  *Sessions
	publicURL string
	role      string
	proxy     *httputil.ReverseProxy
	routes_   map[string]*url.URL // prefixo do caminho (sem /api) -> upstream
	static    string
	secure    bool
}

func serve(ctx context.Context) error {
	name := config.String("OTEL_SERVICE_NAME", "bff")
	shutdown, err := otelx.Setup(ctx, name, version)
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
	kc, err := vc.KV(ctx, config.MustString("VAULT_KEYCLOAK_SECRET"))
	if err != nil {
		return err
	}
	issuer := config.MustString("OIDC_ISSUER")
	var provider *oidc.Provider
	for attempt := 1; ; attempt++ {
		provider, err = oidc.NewProvider(oidc.ClientContext(ctx, otelx.HTTPClient(10*time.Second)), issuer)
		if err == nil || attempt >= 30 {
			break
		}
		slog.Warn("Keycloak ainda não respondeu a descoberta OIDC", "tentativa", attempt, "erro", err)
		time.Sleep(2 * time.Second)
	}
	if err != nil {
		return err
	}
	publicURL := strings.TrimRight(config.MustString("PUBLIC_URL"), "/")
	upstream, err := url.Parse(config.MustString("UPSTREAM_URL"))
	if err != nil {
		return err
	}
	s := &server{
		oauth: &oauth2.Config{ClientID: kc["client_id"], ClientSecret: kc["client_secret"], Endpoint: provider.Endpoint(),
			RedirectURL: publicURL + "/auth/callback", Scopes: []string{oidc.ScopeOpenID, "profile"}},
		verifier:  provider.Verifier(&oidc.Config{ClientID: kc["client_id"]}),
		provider:  provider,
		sessions:  NewSessions(config.Duration("SESSION_TTL", 8*time.Hour)),
		publicURL: publicURL,
		role:      config.String("REQUIRED_ROLE", ""),
		static:    config.String("STATIC_DIR", "/ui"),
		secure:    strings.HasPrefix(publicURL, "https://"),
	}
	// UPSTREAM_ROUTES="policy=http://politicas:8080,med=http://execucao-med:8080": /api/policy/*
	// vai para o primeiro; o resto vai para UPSTREAM_URL.
	s.routes_, err = parseRoutes(config.String("UPSTREAM_ROUTES", ""))
	if err != nil {
		return err
	}
	s.proxy = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			path := strings.TrimPrefix(pr.In.URL.Path, "/api")
			pr.SetURL(s.upstreamFor(path, upstream))
			pr.Out.URL.Path = path
			pr.Out.URL.RawPath = ""
			pr.Out.Header.Del("Cookie") // o cookie da sessão não sai do BFF
		},
		Transport:     otelhttp.NewTransport(http.DefaultTransport),
		FlushInterval: -1, // SSE do log ao vivo
	}
	go s.sessions.Sweep(ctx)

	srv := &http.Server{Addr: config.String("HTTP_ADDR", ":8080"), Handler: otelx.HTTPHandler(securityHeaders(s.routes()), name),
		ReadHeaderTimeout: 5 * time.Second}
	return svcx.Serve(ctx, srv)
}

func parseRoutes(spec string) (map[string]*url.URL, error) {
	out := map[string]*url.URL{}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		prefix, raw, ok := strings.Cut(part, "=")
		u, err := url.Parse(raw)
		if !ok || err != nil || u.Host == "" {
			return nil, errors.New("UPSTREAM_ROUTES inválido: " + part)
		}
		out[strings.Trim(prefix, "/")] = u
	}
	return out, nil
}

func (s *server) upstreamFor(path string, def *url.URL) *url.URL {
	first, _, _ := strings.Cut(strings.TrimPrefix(path, "/"), "/")
	if u, ok := s.routes_[first]; ok {
		return u
	}
	return def
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

type flow struct {
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	StepUp   bool   `json:"u,omitempty"`
	Return   string `json:"r,omitempty"`
}

// safeReturn só aceita caminhos locais (evita open redirect).
func safeReturn(p string) string {
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.Contains(p, "\\") {
		return "/"
	}
	return p
}

func (s *server) cookie(name, value string, maxAge int) *http.Cookie {
	return &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: maxAge, HttpOnly: true, Secure: s.secure,
		SameSite: http.SameSiteLaxMode}
}

// login começa o Authorization Code + PKCE (S256).
func (s *server) login(w http.ResponseWriter, r *http.Request) { s.startFlow(w, r, false) }

// stepUp pede ao Keycloak um novo login com MFA, mesmo com a sessão SSO ativa
// (prompt=login, max_age=0). Na volta, a sessão do BFF recebe os tokens novos, com o
// auth_time renovado.
func (s *server) stepUp(w http.ResponseWriter, r *http.Request) { s.startFlow(w, r, true) }

func (s *server) startFlow(w http.ResponseWriter, r *http.Request, stepUp bool) {
	f := flow{State: randomID(24), Nonce: randomID(24), Verifier: oauth2.GenerateVerifier(), StepUp: stepUp,
		Return: safeReturn(r.URL.Query().Get("return"))}
	raw, _ := json.Marshal(f)
	http.SetCookie(w, s.cookie(flowCookie, base64.RawURLEncoding.EncodeToString(raw), 600))
	opts := []oauth2.AuthCodeOption{oidc.Nonce(f.Nonce), oauth2.S256ChallengeOption(f.Verifier)}
	if stepUp {
		opts = append(opts, oauth2.SetAuthURLParam("prompt", "login"), oauth2.SetAuthURLParam("max_age", "0"))
	}
	http.Redirect(w, r, s.oauth.AuthCodeURL(f.State, opts...), http.StatusFound)
}

func (s *server) callback(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie(flowCookie)
	if err != nil {
		http.Error(w, "fluxo de login expirado: comece de novo em /auth/login", http.StatusBadRequest)
		return
	}
	http.SetCookie(w, s.cookie(flowCookie, "", -1))
	var f flow
	raw, _ := base64.RawURLEncoding.DecodeString(c.Value)
	if json.Unmarshal(raw, &f) != nil || r.URL.Query().Get("state") != f.State {
		http.Error(w, "state inválido", http.StatusBadRequest)
		return
	}
	if e := r.URL.Query().Get("error"); e != "" {
		http.Error(w, "login recusado: "+e, http.StatusUnauthorized)
		return
	}
	ctx := oidc.ClientContext(r.Context(), otelx.HTTPClient(10*time.Second))
	tok, err := s.oauth.Exchange(ctx, r.URL.Query().Get("code"), oauth2.VerifierOption(f.Verifier))
	if err != nil {
		http.Error(w, "troca do código falhou", http.StatusUnauthorized)
		slog.Warn("troca do código", "erro", err)
		return
	}
	rawID, _ := tok.Extra("id_token").(string)
	idt, err := s.verifier.Verify(ctx, rawID)
	if err != nil || idt.Nonce != f.Nonce {
		http.Error(w, "id_token inválido", http.StatusUnauthorized)
		return
	}
	var claims struct {
		Username string `json:"preferred_username"`
		Name     string `json:"name"`
	}
	_ = idt.Claims(&claims)
	src := s.oauth.TokenSource(context.WithoutCancel(ctx), tok)
	if cur := s.session(r); f.StepUp && cur != nil && cur.Username == claims.Username {
		cur.Replace(src, rawID, rolesOf(tok.AccessToken), authTimeOf(tok.AccessToken))
		slog.Info("step-up de MFA", "usuario", cur.Username)
		http.Redirect(w, r, safeReturn(f.Return), http.StatusFound)
		return
	}
	sess := &Session{Username: claims.Username, Name: claims.Name, IDToken: rawID, Roles: rolesOf(tok.AccessToken),
		AuthTime: authTimeOf(tok.AccessToken), src: src}
	s.sessions.New(sess)
	http.SetCookie(w, s.cookie(sessionCookie, sess.ID, int(s.sessions.ttl.Seconds())))
	slog.Info("login", "usuario", sess.Username, "roles", sess.Roles)
	http.Redirect(w, r, safeReturn(f.Return), http.StatusFound)
}

type tokenClaims struct {
	RealmAccess struct {
		Roles []string `json:"roles"`
	} `json:"realm_access"`
	AuthTime int64 `json:"auth_time"`
}

// claimsOf lê o payload do access token só para a UI (quem valida é a API).
func claimsOf(at string) tokenClaims {
	var c tokenClaims
	parts := strings.Split(at, ".")
	if len(parts) != 3 {
		return c
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return c
	}
	_ = json.Unmarshal(raw, &c)
	return c
}

func rolesOf(at string) []string { return claimsOf(at).RealmAccess.Roles }

func authTimeOf(at string) int64 { return claimsOf(at).AuthTime }

func (s *server) session(r *http.Request) *Session {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return nil
	}
	return s.sessions.Get(c.Value)
}

func (s *server) me(w http.ResponseWriter, r *http.Request) {
	sess := s.session(r)
	if sess == nil {
		httpx.Error(w, http.StatusUnauthorized, "unauthorized", "sem sessão")
		return
	}
	roles, authTime := sess.Snapshot()
	var mfaAge *int64
	if authTime > 0 {
		age := time.Now().Unix() - authTime
		mfaAge = &age
	}
	allowed := s.role == ""
	for _, req := range strings.Split(s.role, ",") {
		allowed = allowed || slices.Contains(roles, strings.TrimSpace(req))
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"username": sess.Username, "name": sess.Name, "roles": roles,
		"allowed": allowed, "required_role": s.role, "auth_time": authTime, "mfa_age_s": mfaAge})
}

func (s *server) logout(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-CSRF") != "1" {
		httpx.Error(w, http.StatusForbidden, "csrf", "header X-CSRF ausente")
		return
	}
	out := s.publicURL + "/"
	if sess := s.session(r); sess != nil {
		s.sessions.Delete(sess.ID)
		var meta struct {
			EndSession string `json:"end_session_endpoint"`
		}
		if s.provider.Claims(&meta) == nil && meta.EndSession != "" {
			q := url.Values{"id_token_hint": {sess.IDToken}, "post_logout_redirect_uri": {s.publicURL + "/"}}
			out = meta.EndSession + "?" + q.Encode()
		}
	}
	http.SetCookie(w, s.cookie(sessionCookie, "", -1))
	httpx.JSON(w, http.StatusOK, map[string]string{"logout_url": out})
}

func (s *server) api(w http.ResponseWriter, r *http.Request) {
	sess := s.session(r)
	if sess == nil {
		httpx.Error(w, http.StatusUnauthorized, "unauthorized", "faça login em /auth/login")
		return
	}
	// Proteção contra CSRF: o navegador não manda header próprio entre sites sem CORS.
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get("X-CSRF") != "1" {
		httpx.Error(w, http.StatusForbidden, "csrf", "header X-CSRF ausente")
		return
	}
	at, err := sess.AccessToken()
	if err != nil {
		s.sessions.Delete(sess.ID)
		httpx.Error(w, http.StatusUnauthorized, "session_expired", "sessão expirada: faça login de novo")
		return
	}
	r.Header.Set("Authorization", "Bearer "+at)
	s.proxy.ServeHTTP(w, r)
}

// files serve a SPA; rotas desconhecidas voltam para o index.html.
func (s *server) routes() *http.ServeMux {
	mux := http.NewServeMux()
	httpx.Health(mux, nil)
	mux.HandleFunc("GET /auth/login", s.login)
	mux.HandleFunc("GET /auth/step-up", s.stepUp)
	mux.HandleFunc("GET /auth/callback", s.callback)
	mux.HandleFunc("GET /auth/me", s.me)
	mux.HandleFunc("POST /auth/logout", s.logout)
	mux.HandleFunc("/api/", s.api)
	// "/" sem método: "GET /" conflitaria com "/api/" no ServeMux.
	mux.HandleFunc("/", s.files)
	return mux
}

func (s *server) files(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		httpx.Error(w, http.StatusMethodNotAllowed, "method_not_allowed", "use GET")
		return
	}
	p := filepath.Clean("/" + r.URL.Path)
	full := filepath.Join(s.static, p)
	if st, err := os.Stat(full); err != nil || st.IsDir() {
		full = filepath.Join(s.static, "index.html")
		w.Header().Set("Cache-Control", "no-cache")
	} else if strings.HasPrefix(p, "/assets/") {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	}
	if _, err := os.Stat(full); errors.Is(err, os.ErrNotExist) {
		http.Error(w, "UI não encontrada", http.StatusNotFound)
		return
	}
	http.ServeFile(w, r, full)
}
