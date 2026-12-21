// Package vaultx autentica no HashiCorp Vault com AppRole e lê segredos do KV v2.
//
// Cada serviço recebe só o próprio role_id e secret_id, num volume montado em
// VAULT_APPROLE_DIR (padrão /vault/approle), escrito pelo job vault-init. Nenhum
// segredo fica no docker-compose.yml nem em variável de ambiente do serviço.
package vaultx

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	vault "github.com/hashicorp/vault/api"
	"github.com/hashicorp/vault/api/auth/approle"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
)

// Config do cliente.
type Config struct {
	Addr       string // VAULT_ADDR
	AppRoleDir string // diretório com role_id e secret_id
	Mount      string // mount do KV v2 (padrão "secret")
}

// Client é um cliente autenticado.
type Client struct {
	api   *vault.Client
	mount string
}

var tracer = otel.Tracer("github.com/waelson/securebank-antifraud-agent-lab/services/pkg/vaultx")

// Login autentica com AppRole, tentando de novo enquanto o Vault não responde, e mantém
// o token renovado em segundo plano.
func Login(ctx context.Context, cfg Config) (*Client, error) {
	if cfg.Mount == "" {
		cfg.Mount = "secret"
	}
	if cfg.AppRoleDir == "" {
		cfg.AppRoleDir = "/vault/approle"
	}
	vc := vault.DefaultConfig()
	vc.Address = cfg.Addr
	api, err := vault.NewClient(vc)
	if err != nil {
		return nil, err
	}
	roleID, err := os.ReadFile(filepath.Join(cfg.AppRoleDir, "role_id"))
	if err != nil {
		return nil, fmt.Errorf("vault: role_id: %w", err)
	}
	ar, err := approle.NewAppRoleAuth(strings.TrimSpace(string(roleID)),
		&approle.SecretID{FromFile: filepath.Join(cfg.AppRoleDir, "secret_id")})
	if err != nil {
		return nil, err
	}

	var secret *vault.Secret
	for attempt := 1; ; attempt++ {
		secret, err = api.Auth().Login(ctx, ar)
		if err == nil && secret != nil {
			break
		}
		if attempt >= 30 {
			return nil, fmt.Errorf("vault: login AppRole: %w", err)
		}
		slog.Warn("vault indisponível, tentando de novo", "tentativa", attempt, "erro", err)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}

	if secret.Auth != nil && secret.Auth.Renewable {
		if w, err := api.NewLifetimeWatcher(&vault.LifetimeWatcherInput{Secret: secret}); err == nil {
			go w.Start()
			go func() {
				for {
					select {
					case <-ctx.Done():
						w.Stop()
						return
					case err := <-w.DoneCh():
						if err != nil {
							slog.Error("vault: renovação do token falhou", "erro", err)
						}
						return
					case <-w.RenewCh():
					}
				}
			}()
		}
	}
	return &Client{api: api, mount: cfg.Mount}, nil
}

// KV lê um segredo do KV v2 (ex.: "audit/database").
func (c *Client) KV(ctx context.Context, path string) (map[string]string, error) {
	ctx, span := tracer.Start(ctx, "vault.kv.get")
	defer span.End()
	span.SetAttributes(attribute.String("vault.path", c.mount+"/"+path))
	s, err := c.api.KVv2(c.mount).Get(ctx, path)
	if err != nil {
		span.RecordError(err)
		return nil, fmt.Errorf("vault: %s: %w", path, err)
	}
	out := make(map[string]string, len(s.Data))
	for k, v := range s.Data {
		out[k] = fmt.Sprint(v)
	}
	return out, nil
}

// API dá acesso ao cliente oficial, para casos não cobertos aqui.
func (c *Client) API() *vault.Client { return c.api }

// PutKV grava um segredo no KV v2. Só funciona se a política do AppRole permitir (hoje,
// só o pseudonimizador grava, no próprio mapa de tokens).
func (c *Client) PutKV(ctx context.Context, path string, data map[string]string) error {
	ctx, span := tracer.Start(ctx, "vault.kv.put")
	defer span.End()
	span.SetAttributes(attribute.String("vault.path", c.mount+"/"+path))
	m := make(map[string]any, len(data))
	for k, v := range data {
		m[k] = v
	}
	if _, err := c.api.KVv2(c.mount).Put(ctx, path, m); err != nil {
		span.RecordError(err)
		return fmt.Errorf("vault: gravar %s: %w", path, err)
	}
	return nil
}
