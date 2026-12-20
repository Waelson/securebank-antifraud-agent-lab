// realm-sync aplica o realm-securebank.json num Keycloak que já tem o realm.
//
// O --import-realm do Keycloak só importa quando o realm ainda não existe, então um
// laboratório que já subiu numa fase anterior não veria os clients, audiences e papéis
// novos. Este job usa o partialImport da API de administração:
//
//   - papéis: SKIP (cria os que faltam, não mexe nos que existem);
//   - clients: OVERWRITE (audiences, mappers e redirects voltam a ser os do arquivo);
//   - usuários de service account: OVERWRITE, numa segunda chamada, porque sobrescrever
//     o client recria o usuário dele e os papéis precisam ser aplicados de novo;
//   - usuários humanos: SKIP (senha, TOTP e sessões de quem já usa o lab ficam como estão).
//
// Os placeholders ${KC_...} são trocados pelas variáveis de ambiente, como no import.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

var placeholder = regexp.MustCompile(`\$\{(KC_[A-Z0-9_]+)\}`)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "realm-sync:", err)
		os.Exit(1)
	}
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func run() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	base := strings.TrimRight(env("KEYCLOAK_URL", "http://keycloak.localhost:8080"), "/")
	file := env("REALM_FILE", "/realm/realm-securebank.json")

	raw, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	var missing []string
	raw = placeholder.ReplaceAllFunc(raw, func(m []byte) []byte {
		k := string(placeholder.FindSubmatch(m)[1])
		v, ok := os.LookupEnv(k)
		if !ok || v == "" {
			missing = append(missing, k)
		}
		b, _ := json.Marshal(v)
		return b[1 : len(b)-1] // valor escapado para dentro da string JSON
	})
	if len(missing) > 0 {
		return fmt.Errorf("variáveis sem valor: %s", strings.Join(missing, ", "))
	}
	var realm map[string]any
	if err := json.Unmarshal(raw, &realm); err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	name, _ := realm["realm"].(string)

	token, err := adminToken(ctx, base)
	if err != nil {
		return err
	}
	c := &client{base: base + "/admin/realms/" + name, token: token}

	st, _, err := c.do(ctx, http.MethodGet, "", nil)
	if err != nil {
		return err
	}
	if st == http.StatusNotFound {
		fmt.Printf("realm %s ainda não existe: o --import-realm do Keycloak cria na partida\n", name)
		return nil
	}

	var saUsers, humans []any
	users, _ := realm["users"].([]any)
	for _, u := range users {
		if m, ok := u.(map[string]any); ok && m["serviceAccountClientId"] != nil {
			saUsers = append(saUsers, u)
		} else {
			humans = append(humans, u)
		}
	}

	steps := []struct {
		label  string
		policy string
		body   map[string]any
	}{
		{"papéis", "SKIP", map[string]any{"roles": realm["roles"]}},
		{"clients", "OVERWRITE", map[string]any{"clients": realm["clients"]}},
		{"service accounts", "OVERWRITE", map[string]any{"users": saUsers}},
		{"usuários humanos", "SKIP", map[string]any{"users": humans}},
	}
	for _, s := range steps {
		s.body["ifResourceExists"] = s.policy
		st, out, err := c.do(ctx, http.MethodPost, "/partialImport", s.body)
		if err != nil {
			return err
		}
		if st != http.StatusOK {
			return fmt.Errorf("partialImport %s: %d %s", s.label, st, out)
		}
		var res struct {
			Added, Overwritten, Skipped int
		}
		_ = json.Unmarshal(out, &res)
		fmt.Printf("%-17s adicionados=%d sobrescritos=%d mantidos=%d\n", s.label, res.Added, res.Overwritten, res.Skipped)
	}
	fmt.Printf("realm %s sincronizado com %s\n", name, file)
	return nil
}

func adminToken(ctx context.Context, base string) (string, error) {
	form := url.Values{
		"grant_type": {"password"}, "client_id": {"admin-cli"},
		"username": {env("KEYCLOAK_ADMIN_USER", "admin")}, "password": {os.Getenv("KEYCLOAK_ADMIN_PASSWORD")},
	}
	var last error
	for range 30 { // o Keycloak pode estar terminando de subir
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, base+"/realms/master/protocol/openid-connect/token",
			strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				var t struct {
					AccessToken string `json:"access_token"`
				}
				return t.AccessToken, json.Unmarshal(b, &t)
			}
			err = fmt.Errorf("token de admin: %d %s", resp.StatusCode, b)
			if resp.StatusCode == http.StatusUnauthorized {
				return "", err
			}
		}
		last = err
		time.Sleep(2 * time.Second)
	}
	return "", last
}

type client struct {
	base, token string
}

func (c *client) do(ctx context.Context, method, path string, body any) (int, []byte, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, out, nil
}
