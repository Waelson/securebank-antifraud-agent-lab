package main

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

func TestRolesOf(t *testing.T) {
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"realm_access":{"roles":["operador_simulacao"]}}`))
	if r := rolesOf("x." + payload + ".y"); len(r) != 1 || r[0] != "operador_simulacao" {
		t.Fatalf("roles: %v", r)
	}
}

func TestAPIProxyNeedsSessionAndCSRF(t *testing.T) {
	var gotAuth, gotPath, gotCookie string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth, gotPath, gotCookie = r.Header.Get("Authorization"), r.URL.Path, r.Header.Get("Cookie")
		w.WriteHeader(http.StatusOK)
	}))
	defer up.Close()
	u, _ := url.Parse(up.URL)
	s := &server{sessions: NewSessions(time.Hour)}
	s.proxy = &httputil.ReverseProxy{Rewrite: func(pr *httputil.ProxyRequest) {
		pr.SetURL(u)
		pr.Out.URL.Path = strings.TrimPrefix(pr.In.URL.Path, "/api")
		pr.Out.Header.Del("Cookie")
	}}
	sess := &Session{src: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "tok", Expiry: time.Now().Add(time.Hour)})}
	s.sessions.New(sess)

	do := func(method string, withCookie, withCSRF bool) int {
		req := httptest.NewRequest(method, "/api/runs", nil)
		if withCookie {
			req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sess.ID})
		}
		if withCSRF {
			req.Header.Set("X-CSRF", "1")
		}
		rec := httptest.NewRecorder()
		s.api(rec, req)
		return rec.Code
	}
	if c := do("GET", false, false); c != http.StatusUnauthorized {
		t.Fatalf("sem sessão: %d", c)
	}
	if c := do("POST", true, false); c != http.StatusForbidden {
		t.Fatalf("POST sem X-CSRF: %d", c)
	}
	if c := do("POST", true, true); c != http.StatusOK {
		t.Fatalf("POST com sessão e X-CSRF: %d", c)
	}
	if gotAuth != "Bearer tok" || gotPath != "/runs" || gotCookie != "" {
		t.Fatalf("repasse: auth=%q path=%q cookie=%q", gotAuth, gotPath, gotCookie)
	}
}

func TestRoutesServeSPAAndAPI(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("<html>spa</html>"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := &server{sessions: NewSessions(time.Hour), static: dir}
	mux := s.routes() // não pode entrar em pânico por padrões conflitantes
	get := func(method, path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
		return rec
	}
	if rec := get("GET", "/execucao/qualquer"); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "spa") {
		t.Fatalf("SPA: %d %q", rec.Code, rec.Body.String())
	}
	if rec := get("POST", "/"); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST em /: %d", rec.Code)
	}
	if rec := get("GET", "/api/runs"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("API sem sessão: %d", rec.Code)
	}
}

func TestParseRoutesAndUpstream(t *testing.T) {
	routes, err := parseRoutes("policy=http://politicas:8080, med=http://execucao-med:8080")
	if err != nil {
		t.Fatal(err)
	}
	def, _ := url.Parse("http://casos:8080")
	s := &server{routes_: routes}
	for path, want := range map[string]string{
		"/policy/analista":  "politicas:8080",
		"/med/requests":     "execucao-med:8080",
		"/cases":            "casos:8080",
		"/policyx/analista": "casos:8080",
	} {
		if got := s.upstreamFor(path, def).Host; got != want {
			t.Errorf("%s: upstream %s, esperado %s", path, got, want)
		}
	}
	if _, err := parseRoutes("policy"); err == nil {
		t.Error("rota sem URL deveria falhar")
	}
}

func TestSafeReturn(t *testing.T) {
	for in, want := range map[string]string{
		"/casos/123":        "/casos/123",
		"":                  "/",
		"https://evil.test": "/",
		"//evil.test/x":     "/",
		"/\\evil.test":      "/",
		"/?caso=1&acao=med": "/?caso=1&acao=med",
	} {
		if got := safeReturn(in); got != want {
			t.Errorf("safeReturn(%q) = %q, esperado %q", in, got, want)
		}
	}
}
