package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/MicahParks/jwkset"
	"github.com/MicahParks/keyfunc/v3"
	"github.com/golang-jwt/jwt/v5"
)

const iss = "http://keycloak.localhost:8080/realms/securebank"

func setup(t *testing.T) (*Verifier, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	store := jwkset.NewMemoryStorage()
	jwk, err := jwkset.NewJWKFromKey(key.Public(), jwkset.JWKOptions{Metadata: jwkset.JWKMetadataOptions{KID: "k1", ALG: jwkset.AlgRS256}})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.KeyWrite(t.Context(), jwk); err != nil {
		t.Fatal(err)
	}
	kf, err := keyfunc.New(keyfunc.Options{Storage: store})
	if err != nil {
		t.Fatal(err)
	}
	return NewVerifierWithKeyfunc(Config{Issuer: iss, Audience: "api-auditoria"}, kf), key
}

func sign(t *testing.T, key *rsa.PrivateKey, claims jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = "k1"
	s, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func base(aud string, roles ...string) jwt.MapClaims {
	return jwt.MapClaims{
		"iss": iss, "aud": aud, "sub": "u1", "azp": "lab-smoke",
		"exp":          time.Now().Add(5 * time.Minute).Unix(),
		"realm_access": map[string]any{"roles": roles},
	}
}

func TestMiddleware(t *testing.T) {
	v, key := setup(t)
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	h := v.Middleware("auditor")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, _ := FromContext(r.Context())
		_ = json.NewEncoder(w).Encode(c.Subject)
	}))

	expired := base("api-auditoria", "auditor")
	expired["exp"] = time.Now().Add(-time.Hour).Unix()
	wrongIss := base("api-auditoria", "auditor")
	wrongIss["iss"] = "http://localhost:8080/realms/securebank"

	cases := []struct {
		name   string
		header string
		want   int
	}{
		{"sem token", "", 401},
		{"token lixo", "Bearer abc", 401},
		{"assinatura de outra chave", "Bearer " + sign(t, other, base("api-auditoria", "auditor")), 401},
		{"expirado", "Bearer " + sign(t, key, expired), 401},
		{"iss diferente", "Bearer " + sign(t, key, wrongIss), 401},
		{"audiência errada", "Bearer " + sign(t, key, base("api-core", "auditor")), 401},
		{"sem o papel", "Bearer " + sign(t, key, base("api-auditoria", "analista_n1")), 403},
		{"ok", "Bearer " + sign(t, key, base("api-auditoria", "auditor")), 200},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/audit/records", nil)
			if c.header != "" {
				r.Header.Set("Authorization", c.header)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != c.want {
				t.Fatalf("status = %d, quero %d (%s)", w.Code, c.want, w.Body.String())
			}
		})
	}
}
