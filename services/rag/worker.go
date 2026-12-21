package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"

	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/kafkax"
)

// Worker processa a fila de jobs: "process" (validação, extração, varredura, chunks) e
// "publish" (embeddings e publicação de uma versão aprovada). Um job é só o id da versão e
// o tenant; o conteúdo é lido numa transação do próprio tenant (RLS).
type Worker struct {
	DB        *pgxpool.Pool
	Proc      *Processor
	Interval  time.Duration
	MaxTries  int
	EmbedSize int
}

type job struct {
	ID        int64
	VersionID string
	Tenant    string
	Kind      string
	Attempts  int
}

var tracer = otel.Tracer("rag-api")

func (w *Worker) Run(ctx context.Context) error {
	if w.Interval == 0 {
		w.Interval = time.Second
	}
	if w.MaxTries == 0 {
		w.MaxTries = 5
	}
	if w.EmbedSize == 0 {
		w.EmbedSize = 64
	}
	t := time.NewTicker(w.Interval)
	defer t.Stop()
	for {
		for {
			j, err := w.claim(ctx)
			if err != nil {
				if !errors.Is(err, pgx.ErrNoRows) && ctx.Err() == nil {
					slog.Warn("fila de jobs", "erro", err)
				}
				break
			}
			w.run(ctx, j)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}

// claim pega o próximo job e o "aluga" por 2 minutos: se o processo cair no meio, outro
// worker pega de novo depois disso.
func (w *Worker) claim(ctx context.Context) (job, error) {
	var j job
	err := w.DB.QueryRow(ctx, `
		UPDATE jobs SET attempts = attempts + 1, run_after = now() + interval '2 minutes'
		WHERE job_id = (SELECT job_id FROM jobs WHERE status = 'pending' AND run_after <= now()
		                ORDER BY job_id FOR UPDATE SKIP LOCKED LIMIT 1)
		RETURNING job_id, version_id, tenant, kind, attempts`).Scan(&j.ID, &j.VersionID, &j.Tenant, &j.Kind, &j.Attempts)
	return j, err
}

func (w *Worker) run(ctx context.Context, j job) {
	ctx, span := tracer.Start(ctx, "rag.job."+j.Kind)
	defer span.End()
	span.SetAttributes(attribute.String("rag.version_id", j.VersionID), attribute.String("rag.tenant", j.Tenant),
		attribute.Int("rag.attempt", j.Attempts))
	var err error
	switch j.Kind {
	case "process":
		err = w.process(ctx, j)
	case "publish":
		err = w.publish(ctx, j)
	}
	if err == nil {
		_, _ = w.DB.Exec(ctx, `UPDATE jobs SET status = 'done', last_error = NULL WHERE job_id = $1`, j.ID)
		return
	}
	span.RecordError(err)
	span.SetStatus(codes.Error, err.Error())
	slog.Warn("job falhou", "job", j.ID, "tipo", j.Kind, "versao", j.VersionID, "tentativa", j.Attempts, "erro", err)
	if j.Attempts >= w.MaxTries {
		_, _ = w.DB.Exec(ctx, `UPDATE jobs SET status = 'failed', last_error = $2 WHERE job_id = $1`, j.ID, err.Error())
		w.giveUp(ctx, j, err)
		return
	}
	backoff := time.Duration(j.Attempts*j.Attempts) * 5 * time.Second
	_, _ = w.DB.Exec(ctx, `UPDATE jobs SET last_error = $2, run_after = now() + $3::interval WHERE job_id = $1`,
		j.ID, err.Error(), fmt.Sprintf("%d seconds", int(backoff.Seconds())))
}

// giveUp marca a versão depois da última tentativa: upload que não processou vira
// rejeição automática; publicação que não terminou vira publish_failed (o curador pode
// tentar de novo).
func (w *Worker) giveUp(ctx context.Context, j job, cause error) {
	_ = inTenant(ctx, w.DB, j.Tenant, func(tx pgx.Tx) error {
		v, err := loadVersionTx(ctx, tx, j.VersionID, true)
		if err != nil {
			return err
		}
		msg := cause.Error()
		switch j.Kind {
		case "process":
			if v.Status != stReceived && v.Status != stProcessing {
				return nil
			}
			return w.rejectAuto(ctx, tx, v, "falha no processamento: "+msg, "processing_failed")
		case "publish":
			if v.Status != stApproved {
				return nil
			}
			if _, err := tx.Exec(ctx, `UPDATE document_versions SET status = $2, last_error = $3 WHERE version_id = $1`,
				v.VersionID, stPublishFailed, msg); err != nil {
				return err
			}
			return addEvent(ctx, tx, v, "publish_failed", serviceName, map[string]any{"erro": msg})
		}
		return nil
	})
}

func addEvent(ctx context.Context, tx pgx.Tx, v *Version, step, actor string, detail map[string]any) error {
	if detail == nil {
		detail = map[string]any{}
	}
	raw, _ := json.Marshal(detail)
	_, err := tx.Exec(ctx, `INSERT INTO version_events (version_id, tenant, step, actor, detail) VALUES ($1,$2,$3,$4,$5)`,
		v.VersionID, v.Tenant, step, actor, raw)
	return err
}

func baseChange(v *Version, change string) docChange {
	d := docChange{Tenant: v.Tenant, DocumentID: v.DocumentID, VersionID: v.VersionID, VersionNo: v.VersionNo,
		Collection: v.Collection, Classification: v.Classification, Title: v.Title, Change: change, SHA256: v.SHA256,
		Status: v.Status, ValidFrom: v.ValidFrom.UTC().Format(time.RFC3339)}
	if v.ValidUntil != nil {
		s := v.ValidUntil.UTC().Format(time.RFC3339)
		d.ValidUntil = &s
	}
	return d
}

var svcActor = &kafkax.Actor{Type: "service", ID: serviceName}

func (w *Worker) rejectAuto(ctx context.Context, tx pgx.Tx, v *Version, reason, rule string) error {
	if _, err := tx.Exec(ctx, `UPDATE document_versions SET status = $2, rejected_by = $3, rejected_reason = $4 WHERE version_id = $1`,
		v.VersionID, stRejectedAuto, serviceName, reason); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM quarantine_files WHERE version_id = $1`, v.VersionID); err != nil {
		return err
	}
	if err := addEvent(ctx, tx, v, "rejected_auto", serviceName, map[string]any{"motivo": reason, "regra": rule}); err != nil {
		return err
	}
	v.Status = stRejectedAuto
	d := baseChange(v, "rejected_auto")
	d.Reason = &reason
	return writeDocEvent(ctx, tx, svcActor, d)
}

// process: tipo real -> extração -> varredura (PII, injection, texto oculto) -> chunks.
func (w *Worker) process(ctx context.Context, j job) error {
	var v *Version
	var data []byte
	err := inTenant(ctx, w.DB, j.Tenant, func(tx pgx.Tx) error {
		var err error
		if v, err = loadVersionTx(ctx, tx, j.VersionID, true); err != nil {
			return err
		}
		if v.Status != stReceived && v.Status != stProcessing {
			return nil
		}
		if err := tx.QueryRow(ctx, `SELECT content FROM quarantine_files WHERE version_id = $1`, j.VersionID).Scan(&data); err != nil {
			return err
		}
		if v.Status == stReceived {
			if _, err := tx.Exec(ctx, `UPDATE document_versions SET status = $2 WHERE version_id = $1`, v.VersionID, stProcessing); err != nil {
				return err
			}
			v.Status = stProcessing
			return addEvent(ctx, tx, v, "processing", serviceName, nil)
		}
		return nil
	})
	if err != nil || v == nil || v.Status != stProcessing {
		return err
	}

	fc := checkFile(v.Filename, data)
	if fc.Reject != "" {
		return inTenant(ctx, w.DB, j.Tenant, func(tx pgx.Tx) error {
			if err := addEvent(ctx, tx, v, "type_check", serviceName, map[string]any{"ok": false, "regra": fc.Rule}); err != nil {
				return err
			}
			return w.rejectAuto(ctx, tx, v, fc.Reject, fc.Rule)
		})
	}
	if fc.Type != v.FileType {
		// O tipo declarado no upload vem da extensão; aqui vale o tipo real.
		v.FileType = fc.Type
	}
	ex, err := w.Proc.Extract(ctx, fc.Type, data)
	if err != nil {
		return err
	}
	if strings.TrimSpace(ex.Text) == "" {
		return inTenant(ctx, w.DB, j.Tenant, func(tx pgx.Tx) error {
			return w.rejectAuto(ctx, tx, v, "nenhum texto extraído (PDF escaneado sem camada de texto? OCR não está habilitado no laboratório)", "no_text")
		})
	}
	masked, findings := Scan(ex.Text)
	for _, wr := range ex.Warnings {
		f := Finding{Kind: wr.Kind, Severity: wr.Severity, Rule: wr.Rule, Detail: wr.Detail}
		if wr.Excerpt != "" {
			f.Excerpt, _ = maskPII(wr.Excerpt)
		}
		findings = append(findings, f)
	}
	chunks, err := w.Proc.Chunk(ctx, masked)
	if err != nil {
		return err
	}
	if len(chunks) == 0 {
		return inTenant(ctx, w.DB, j.Tenant, func(tx pgx.Tx) error {
			return w.rejectAuto(ctx, tx, v, "o texto extraído não gerou nenhum chunk", "no_chunks")
		})
	}
	col, _ := collectionByID(v.Collection)
	two := col.Critical || needsTwo(findings)
	return inTenant(ctx, w.DB, j.Tenant, func(tx pgx.Tx) error {
		cur, err := loadVersionTx(ctx, tx, j.VersionID, true)
		if err != nil || cur.Status != stProcessing {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE document_versions SET status = $2, file_type = $3, extracted_text = $4, pages = $5,
			pii_found = $6, requires_two = $7 WHERE version_id = $1`,
			v.VersionID, stPendingReview, fc.Type, masked, ex.Pages, piiCount(findings), two); err != nil {
			return err
		}
		counts := map[string]int{}
		for _, f := range findings {
			counts[f.Kind]++
			var exc *string
			if f.Excerpt != "" {
				exc = &f.Excerpt
			}
			if _, err := tx.Exec(ctx, `INSERT INTO version_alerts (version_id, tenant, kind, severity, rule, detail, excerpt)
				VALUES ($1,$2,$3,$4,$5,$6,$7)`, v.VersionID, v.Tenant, f.Kind, f.Severity, f.Rule, f.Detail, exc); err != nil {
				return err
			}
		}
		for _, c := range chunks {
			if _, err := tx.Exec(ctx, `INSERT INTO chunks (version_id, document_id, tenant, collection, ord, text, sha256,
				classification, valid_from, valid_until) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
				v.VersionID, v.DocumentID, v.Tenant, v.Collection, c.Ord, c.Text, sha256Hex([]byte(c.Text)),
				v.Classification, v.ValidFrom, v.ValidUntil); err != nil {
				return err
			}
		}
		for _, s := range []struct {
			step   string
			detail map[string]any
		}{
			{"type_check", map[string]any{"ok": true, "tipo_real": fc.Type}},
			{"extracted", map[string]any{"caracteres": len(ex.Text), "paginas": ex.Pages}},
			{"scanned", map[string]any{"alertas": counts, "pii_mascarada": piiCount(findings)}},
			{"chunked", map[string]any{"chunks": len(chunks)}},
			{"pending_review", map[string]any{"quatro_olhos": two}},
		} {
			if err := addEvent(ctx, tx, v, s.step, serviceName, s.detail); err != nil {
				return err
			}
		}
		v.Status = stPendingReview
		d := baseChange(v, "pending_review")
		d.Alerts = counts
		n := len(chunks)
		d.ChunkCount = &n
		return writeDocEvent(ctx, tx, svcActor, d)
	})
}

// publish: embeddings dos chunks (já mascarados) e troca da versão em vigor.
func (w *Worker) publish(ctx context.Context, j job) error {
	var v *Version
	var ids, texts []string
	err := inTenant(ctx, w.DB, j.Tenant, func(tx pgx.Tx) error {
		var err error
		if v, err = loadVersionTx(ctx, tx, j.VersionID, false); err != nil {
			return err
		}
		if v.Status != stApproved {
			return nil
		}
		rows, err := tx.Query(ctx, `SELECT chunk_id, text FROM chunks WHERE version_id = $1 ORDER BY ord`, j.VersionID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id, t string
			if err := rows.Scan(&id, &t); err != nil {
				return err
			}
			ids, texts = append(ids, id), append(texts, t)
		}
		return rows.Err()
	})
	if err != nil || v == nil || v.Status != stApproved {
		return err
	}
	vectors := make([][]float32, 0, len(texts))
	model := ""
	for i := 0; i < len(texts); i += w.EmbedSize {
		end := min(i+w.EmbedSize, len(texts))
		e, err := w.Proc.Embed(ctx, texts[i:end], v.Classification, model)
		if err != nil {
			return err
		}
		if e.Dims != 1536 {
			return fmt.Errorf("embedding com %d dimensões (a coluna é vector(1536))", e.Dims)
		}
		model = e.Model // todos os lotes com o mesmo modelo
		vectors = append(vectors, e.Vectors...)
	}
	return inTenant(ctx, w.DB, j.Tenant, func(tx pgx.Tx) error {
		cur, err := loadVersionTx(ctx, tx, j.VersionID, true)
		if err != nil || cur.Status != stApproved {
			return err
		}
		// Trava o documento: duas publicações do mesmo documento não se cruzam.
		var prev *string
		if err := tx.QueryRow(ctx, `SELECT published_version FROM documents WHERE document_id = $1 FOR UPDATE`, v.DocumentID).Scan(&prev); err != nil {
			return err
		}
		hashes := make([]string, 0, len(ids))
		for i, id := range ids {
			var h string
			if err := tx.QueryRow(ctx, `UPDATE chunks SET embedding = $2::vector, embedding_model = $3, active = true
				WHERE chunk_id = $1 RETURNING sha256`, id, vectorLiteral(vectors[i]), model).Scan(&h); err != nil {
				return err
			}
			hashes = append(hashes, h)
		}
		digest := sha256Hex([]byte(strings.Join(hashes, "\n")))
		if prev != nil && *prev != v.VersionID {
			pv, err := loadVersionTx(ctx, tx, *prev, true)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE chunks SET active = false WHERE version_id = $1`, *prev); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE document_versions SET status = $2 WHERE version_id = $1`, *prev, stSuperseded); err != nil {
				return err
			}
			if err := addEvent(ctx, tx, pv, "superseded", serviceName, map[string]any{"substituida_por": v.VersionNo}); err != nil {
				return err
			}
			pv.Status = stSuperseded
			pd := baseChange(pv, "superseded")
			pd.PreviousID = &v.VersionID
			if err := writeDocEvent(ctx, tx, svcActor, pd); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE documents SET published_version = $2 WHERE document_id = $1`, v.DocumentID, v.VersionID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE document_versions SET status = $2, published_at = now(), embedding_model = $3,
			chunks_digest = $4, last_error = NULL WHERE version_id = $1`, v.VersionID, stPublished, model, digest); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM quarantine_files WHERE version_id = $1`, v.VersionID); err != nil {
			return err
		}
		if err := addEvent(ctx, tx, v, "published", serviceName, map[string]any{"chunks": len(ids), "modelo": model, "chunks_digest": digest}); err != nil {
			return err
		}
		v.Status = stPublished
		d := baseChange(v, "published")
		n := len(ids)
		d.ChunkCount, d.ChunksDigest, d.EmbeddingModel = &n, &digest, &model
		d.Approvers = cur.Approvals
		d.PreviousID = prev
		return writeDocEvent(ctx, tx, svcActor, d)
	})
}
