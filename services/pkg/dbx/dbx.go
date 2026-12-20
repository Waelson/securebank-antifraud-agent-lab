// Package dbx abre o pool do PostgreSQL com as credenciais lidas do Vault e com spans
// de SQL no OpenTelemetry.
package dbx

import (
	"context"
	"fmt"
	"log/slog"
	"net/url"
	"time"

	"github.com/exaring/otelpgx"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/vaultx"
)

// FromVault lê {host, port, dbname, username, password} em secretPath e conecta.
func FromVault(ctx context.Context, vc *vaultx.Client, secretPath string) (*pgxpool.Pool, error) {
	s, err := vc.KV(ctx, secretPath)
	if err != nil {
		return nil, err
	}
	slog.Info("credenciais do banco lidas do Vault", "path", "secret/"+secretPath, "usuario", s["username"])
	u := url.URL{
		Scheme:   "postgres",
		User:     url.UserPassword(s["username"], s["password"]),
		Host:     fmt.Sprintf("%s:%s", s["host"], s["port"]),
		Path:     "/" + s["dbname"],
		RawQuery: "sslmode=disable&application_name=" + url.QueryEscape(s["username"]),
	}
	return Connect(ctx, u.String())
}

// Connect abre o pool e espera o banco responder.
func Connect(ctx context.Context, dsn string) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	cfg.ConnConfig.Tracer = otelpgx.NewTracer() // sem parâmetros nos spans: nada de PII no Jaeger
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	for attempt := 1; ; attempt++ {
		pctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		err = pool.Ping(pctx)
		cancel()
		if err == nil {
			return pool, nil
		}
		if attempt >= 30 {
			pool.Close()
			return nil, fmt.Errorf("postgres: %w", err)
		}
		select {
		case <-ctx.Done():
			pool.Close()
			return nil, ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}
