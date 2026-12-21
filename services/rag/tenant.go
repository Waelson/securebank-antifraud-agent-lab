package main

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var errNoTenant = errors.New("token sem tenant")

// inTenant roda fn numa transação com app.tenant definido (SET LOCAL). As políticas de RLS
// das tabelas comparam a coluna tenant com esse valor: tudo o que fn lê ou grava fica
// restrito ao tenant, mesmo se uma consulta esquecer o filtro.
func inTenant(ctx context.Context, db *pgxpool.Pool, tenant string, fn func(pgx.Tx) error) error {
	if tenant == "" {
		return errNoTenant
	}
	return pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant', $1, true)`, tenant); err != nil {
			return err
		}
		return fn(tx)
	})
}
