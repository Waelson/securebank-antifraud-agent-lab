package main

import (
	"context"

	"github.com/jackc/pgx/v5"
)

const versionCols = `v.version_id, v.document_id, v.tenant, d.title, d.collection, d.owner, d.tags, v.version_no, v.status,
	v.filename, v.file_type, v.size_bytes, v.sha256, v.classification, v.valid_from, v.valid_until,
	(v.status = 'published' AND v.valid_from <= now() AND (v.valid_until IS NULL OR v.valid_until > now())),
	v.uploaded_by, v.uploaded_at, v.pages, v.pii_found, v.requires_two,
	(SELECT count(*) FROM version_alerts a WHERE a.version_id = v.version_id AND a.status = 'open'),
	coalesce((SELECT array_agg(p.approver ORDER BY p.approved_at) FROM version_approvals p WHERE p.version_id = v.version_id), '{}'),
	v.rejected_by, v.rejected_reason, v.published_at, v.embedding_model, v.chunks_digest, v.last_error`

const versionFrom = ` FROM document_versions v JOIN documents d ON d.document_id = v.document_id`

func scanVersion(row pgx.Row) (*Version, error) {
	var v Version
	err := row.Scan(&v.VersionID, &v.DocumentID, &v.Tenant, &v.Title, &v.Collection, &v.Owner, &v.Tags, &v.VersionNo, &v.Status,
		&v.Filename, &v.FileType, &v.SizeBytes, &v.SHA256, &v.Classification, &v.ValidFrom, &v.ValidUntil, &v.InForce,
		&v.UploadedBy, &v.UploadedAt, &v.Pages, &v.PIIFound, &v.RequiresTwo, &v.OpenAlerts, &v.Approvals,
		&v.RejectedBy, &v.RejectedReason, &v.PublishedAt, &v.EmbeddingModel, &v.ChunksDigest, &v.LastError)
	if err != nil {
		return nil, err
	}
	return &v, nil
}

// loadVersionTx lê a versão (com os dados do documento). forUpdate trava a linha da versão.
func loadVersionTx(ctx context.Context, tx pgx.Tx, id string, forUpdate bool) (*Version, error) {
	q := `SELECT ` + versionCols + versionFrom + ` WHERE v.version_id = $1`
	if forUpdate {
		q += ` FOR UPDATE OF v`
	}
	return scanVersion(tx.QueryRow(ctx, q, id))
}

func queryVersions(ctx context.Context, tx pgx.Tx, where string, args ...any) ([]Version, error) {
	rows, err := tx.Query(ctx, `SELECT `+versionCols+versionFrom+` `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Version{}
	for rows.Next() {
		v, err := scanVersion(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *v)
	}
	return out, rows.Err()
}
