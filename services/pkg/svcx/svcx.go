// Package svcx junta o que todo binário Go do laboratório repete: log em JSON, contexto
// cancelado por sinal, subcomandos (serve, migrate, healthcheck), login no Vault com
// AppRole e cliente HTTP com token de serviço do Keycloak (client credentials).
package svcx

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"

	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/config"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/vaultx"
)

// Command é um subcomando do binário.
type Command func(ctx context.Context) error

// Main roda o subcomando pedido em os.Args[1] (padrão "serve"). "healthcheck" já vem
// pronto: a imagem distroless não tem curl, então o healthcheck do compose chama o
// próprio binário.
func Main(service string, cmds map[string]Command) {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)).With("service", service))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	name := "serve"
	if len(os.Args) > 1 {
		name = os.Args[1]
	}
	if _, ok := cmds["healthcheck"]; !ok {
		cmds["healthcheck"] = Healthcheck
	}
	cmd, ok := cmds[name]
	var err error
	if !ok {
		names := make([]string, 0, len(cmds))
		for k := range cmds {
			names = append(names, k)
		}
		err = fmt.Errorf("comando desconhecido: %s (use %s)", name, strings.Join(names, ", "))
	} else {
		err = cmd(ctx)
	}
	if err != nil && !errors.Is(err, context.Canceled) {
		slog.Error("encerrando com erro", "erro", err)
		stop()
		os.Exit(1)
	}
}

// Healthcheck consulta o /readyz do próprio processo.
func Healthcheck(ctx context.Context) error {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1"+config.String("HTTP_ADDR", ":8080")+"/readyz", nil)
	resp, err := (&http.Client{Timeout: 2 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("readyz: %d", resp.StatusCode)
	}
	return nil
}

// VaultLogin autentica com o AppRole montado em VAULT_APPROLE_DIR.
func VaultLogin(ctx context.Context) (*vaultx.Client, error) {
	return vaultx.Login(ctx, vaultx.Config{
		Addr:       config.String("VAULT_ADDR", "http://vault:8200"),
		AppRoleDir: config.String("VAULT_APPROLE_DIR", "/vault/approle"),
	})
}

// ServiceClient devolve um cliente HTTP que propaga o traceparent e envia o token de
// serviço do client cujo segredo está em secretPath (ex.: "core/keycloak"). O token é
// pedido ao Keycloak por client credentials e reaproveitado até perto de expirar.
func ServiceClient(ctx context.Context, vc *vaultx.Client, secretPath, issuer string, timeout time.Duration) (*http.Client, string, error) {
	s, err := vc.KV(ctx, secretPath)
	if err != nil {
		return nil, "", err
	}
	cc := clientcredentials.Config{
		ClientID:     s["client_id"],
		ClientSecret: s["client_secret"],
		TokenURL:     strings.TrimRight(issuer, "/") + "/protocol/openid-connect/token",
		AuthStyle:    oauth2.AuthStyleInParams,
	}
	// O pedido do token também é rastreado, mas sem o cliente com token (evita laço).
	base := &http.Client{Timeout: 10 * time.Second, Transport: otelhttp.NewTransport(http.DefaultTransport)}
	tctx := context.WithValue(context.Background(), oauth2.HTTPClient, base)
	src := oauth2.ReuseTokenSourceWithExpiry(nil, cc.TokenSource(tctx), 30*time.Second)
	return &http.Client{
		Timeout: timeout,
		Transport: otelhttp.NewTransport(&oauth2.Transport{
			Source: src,
			Base:   http.DefaultTransport,
		}),
	}, s["client_id"], nil
}

// Serve sobe o servidor HTTP e o encerra com elegância quando o contexto é cancelado.
func Serve(ctx context.Context, srv *http.Server) error {
	errc := make(chan error, 1)
	go func() {
		slog.Info("API no ar", "addr", srv.Addr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errc <- err
		}
	}()
	var err error
	select {
	case <-ctx.Done():
	case err = <-errc:
	}
	c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(c)
	return err
}
