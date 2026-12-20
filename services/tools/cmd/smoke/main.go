// smoke confere o critério de pronto da fundação:
//
//  1. a API de auditoria rejeita chamada sem token e com token inválido;
//  2. um token do Keycloak (client credentials, segredo lido do Vault) é aceito;
//  3. um evento de teste publicado no Kafka aparece na auditoria com hash;
//  4. GET /audit/verify confirma a cadeia;
//  5. o mesmo trace aparece no Jaeger, com spans do produtor e da auditoria.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"go.opentelemetry.io/otel"

	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/config"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/kafkax"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/otelx"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/vaultx"
)

var (
	auditURL  = config.String("AUDIT_URL", "http://auditoria:8080")
	jaegerURL = config.String("JAEGER_URL", "http://jaeger:16686")
	issuer    = config.String("OIDC_ISSUER", "http://keycloak.localhost:8080/realms/securebank")
	hc        = &http.Client{Timeout: 10 * time.Second}
	failures  = 0
)

func step(ok bool, msg string, args ...any) {
	mark := "✅"
	if !ok {
		mark = "❌"
		failures++
	}
	fmt.Printf("%s %s\n", mark, fmt.Sprintf(msg, args...))
}

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	shutdown, err := otelx.Setup(ctx, "smoke-test", "0.1.0")
	must(err)

	fmt.Println("Teste de fumaça da fundação SecureBank Antifraude")
	fmt.Println(strings.Repeat("-", 60))

	// 1. Sem token e com token inválido.
	st, _ := get(ctx, auditURL+"/audit/records", "")
	step(st == http.StatusUnauthorized, "auditoria sem token responde 401 (recebido %d)", st)
	st, _ = get(ctx, auditURL+"/audit/records", "token-falso")
	step(st == http.StatusUnauthorized, "auditoria com token inválido responde 401 (recebido %d)", st)

	// 2. Token do Keycloak com o segredo do client lido do Vault.
	vc, err := vaultx.Login(ctx, vaultx.Config{Addr: config.String("VAULT_ADDR", "http://vault:8200"),
		AppRoleDir: config.String("VAULT_APPROLE_DIR", "/vault/approle")})
	must(err)
	kc, err := vc.KV(ctx, "lab-smoke/keycloak")
	must(err)
	step(kc["client_secret"] != "", "segredo do client lab-smoke lido do Vault via AppRole")
	token, err := clientCredentials(ctx, kc["client_id"], kc["client_secret"])
	step(err == nil, "token obtido no Keycloak por client credentials %v", errOrEmpty(err))
	if err != nil {
		os.Exit(1)
	}

	// 3. Publica o evento de teste dentro de um span.
	tracer := otel.Tracer("smoke-test")
	sctx, span := tracer.Start(ctx, "smoke-test.publish")
	traceID := otelx.TraceID(sctx)
	prod, err := kafkax.NewProducer(config.List("KAFKA_BROKERS", []string{"kafka:9092"}))
	must(err)
	env, err := kafkax.NewEnvelope(sctx, "platform.smoke_test", "1.0", "smoke-test",
		map[string]any{"message": "teste de fumaça da fundação"})
	must(err)
	env.Actor = &kafkax.Actor{Type: "service", ID: kc["client_id"]}
	err = prod.Publish(sctx, "platform.smoke_test", env.EventID, env)
	span.End()
	prod.Close()
	step(err == nil, "evento platform.smoke_test publicado (trace_id %s) %v", traceID, errOrEmpty(err))

	// 4. Aparece na auditoria com hash.
	var rec map[string]any
	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) && rec == nil {
		st, body := get(ctx, auditURL+"/audit/records?trace_id="+traceID, token)
		if st == http.StatusOK {
			var out struct {
				Records []map[string]any `json:"records"`
			}
			_ = json.Unmarshal(body, &out)
			if len(out.Records) > 0 {
				rec = out.Records[0]
				break
			}
		}
		time.Sleep(time.Second)
	}
	step(rec != nil && len(fmt.Sprint(rec["hash"])) == 64,
		"evento gravado na auditoria: seq=%v hash=%.16v… prev_hash=%.16v…", val(rec, "seq"), val(rec, "hash"), val(rec, "prev_hash"))

	st, body := get(ctx, auditURL+"/audit/verify", token)
	var vr map[string]any
	_ = json.Unmarshal(body, &vr)
	step(st == http.StatusOK && vr["ok"] == true, "GET /audit/verify confirma a cadeia: %s", strings.TrimSpace(string(body)))

	// 5. Trace no Jaeger com spans das duas pontas.
	_ = shutdown(ctx) // envia os spans pendentes do smoke-test
	services := map[string]bool{}
	deadline = time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) && !(services["smoke-test"] && services["auditoria"]) {
		st, body := get(ctx, jaegerURL+"/api/traces/"+traceID, "")
		if st == http.StatusOK {
			var tr struct {
				Data []struct {
					Processes map[string]struct {
						ServiceName string `json:"serviceName"`
					} `json:"processes"`
				} `json:"data"`
			}
			_ = json.Unmarshal(body, &tr)
			for _, d := range tr.Data {
				for _, p := range d.Processes {
					services[p.ServiceName] = true
				}
			}
		}
		time.Sleep(2 * time.Second)
	}
	step(services["smoke-test"] && services["auditoria"], "trace %s no Jaeger com spans de %v", traceID, keys(services))
	fmt.Printf("   abrir: http://localhost:16686/trace/%s\n", traceID)

	fmt.Println(strings.Repeat("-", 60))
	if failures > 0 {
		fmt.Printf("%d verificação(ões) falharam\n", failures)
		os.Exit(1)
	}
	fmt.Println("Fundação OK")
}

func clientCredentials(ctx context.Context, id, secret string) (string, error) {
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {id}, "client_secret": {secret}}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, issuer+"/protocol/openid-connect/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := hc.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%d %s", resp.StatusCode, raw)
	}
	var t struct {
		AccessToken string `json:"access_token"`
	}
	return t.AccessToken, json.Unmarshal(raw, &t)
}

func get(ctx context.Context, u, token string) (int, []byte) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return 0, []byte(err.Error())
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func val(m map[string]any, k string) any {
	if m == nil {
		return "-"
	}
	return m[k]
}

func keys(m map[string]bool) []string {
	out := []string{}
	for k := range m {
		out = append(out, k)
	}
	return out
}

func errOrEmpty(err error) string {
	if err == nil {
		return ""
	}
	return "(" + err.Error() + ")"
}

func must(err error) {
	if err != nil {
		fmt.Println("❌", err)
		os.Exit(1)
	}
}
