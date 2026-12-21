package main

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/auth"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/httpx"
)

// API registra as rotas da plataforma de conhecimento.
type API struct {
	DB   *pgxpool.Pool
	Proc *Processor
	// MinRelevance por modelo de embedding (a escala do cosseno muda de um modelo para outro).
	MinRelevance map[string]float64
	DefaultMin   float64
	MaxK         int
	Now          func() time.Time
}

var uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func (a *API) Register(mux *http.ServeMux, v *auth.Verifier) {
	any := v.Middleware()
	up := v.Middleware(roleContributor, roleCurator)
	cur := v.Middleware(roleCurator)
	adm := v.Middleware(roleAdmin)
	mux.Handle("GET /whoami", any(http.HandlerFunc(a.whoami)))
	mux.Handle("GET /collections", any(http.HandlerFunc(a.listCollections)))
	mux.Handle("POST /documents", up(http.HandlerFunc(a.upload)))
	mux.Handle("GET /documents", up(http.HandlerFunc(a.listDocuments)))
	mux.Handle("GET /documents/{id}", up(a.withID(a.getDocument)))
	mux.Handle("POST /documents/{id}/rollback", cur(a.withID(a.rollback)))
	mux.Handle("GET /versions", up(http.HandlerFunc(a.listVersions)))
	mux.Handle("GET /versions/{id}", up(a.withID(a.getVersion)))
	mux.Handle("POST /versions/{id}/alerts/{alert}/resolve", cur(a.withID(a.resolveAlert)))
	mux.Handle("POST /versions/{id}/approve", cur(a.withID(a.approve)))
	mux.Handle("POST /versions/{id}/reject", cur(a.withID(a.reject)))
	mux.Handle("POST /versions/{id}/retire", cur(a.withID(a.retire)))
	mux.Handle("POST /versions/{id}/retry", cur(a.withID(a.retry)))
	mux.Handle("POST /search", any(http.HandlerFunc(a.search)))
	mux.Handle("GET /usage", cur(http.HandlerFunc(a.usage)))
	mux.Handle("GET /tenants", adm(http.HandlerFunc(a.listTenants)))
	mux.Handle("POST /tenants", adm(http.HandlerFunc(a.createTenant)))
}

func (a *API) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func claimsOf(r *http.Request) *auth.Claims {
	c, _ := auth.FromContext(r.Context())
	return c
}

func (a *API) withID(h func(w http.ResponseWriter, r *http.Request, c *auth.Claims, id string)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !uuidRe.MatchString(id) {
			httpx.Error(w, http.StatusBadRequest, "invalid_request", "id deve ser um UUID")
			return
		}
		c := claimsOf(r)
		if c.Tenant == "" {
			httpx.Error(w, http.StatusForbidden, "no_tenant", "o token não traz o claim tenant")
			return
		}
		trace.SpanFromContext(r.Context()).SetAttributes(attribute.String("rag.id", id), attribute.String("rag.tenant", c.Tenant))
		h(w, r, c, id)
	})
}

// errHTTP é um erro com status, devolvido de dentro das transações.
type errHTTP struct {
	status    int
	code, msg string
}

func (e *errHTTP) Error() string { return e.msg }

func fail(status int, code, msg string, args ...any) error {
	return &errHTTP{status: status, code: code, msg: fmt.Sprintf(msg, args...)}
}

func writeErr(w http.ResponseWriter, err error) {
	var he *errHTTP
	switch {
	case errors.As(err, &he):
		httpx.Error(w, he.status, he.code, he.msg)
	case errors.Is(err, pgx.ErrNoRows):
		httpx.Error(w, http.StatusNotFound, "not_found", "não encontrado neste tenant")
	case errors.Is(err, errNoTenant):
		httpx.Error(w, http.StatusForbidden, "no_tenant", "o token não traz o claim tenant")
	default:
		slog.Error("erro interno", "erro", err)
		httpx.Error(w, http.StatusInternalServerError, "internal", "erro interno")
	}
}

// ---------------------------------------------------------------- informações

func (a *API) whoami(w http.ResponseWriter, r *http.Request) {
	c := claimsOf(r)
	httpx.JSON(w, http.StatusOK, map[string]any{
		"username": c.Username(), "tenant": c.Tenant, "actor_type": c.ActorType,
		"can_upload": c.HasRole(roleContributor) || c.HasRole(roleCurator), "can_curate": c.HasRole(roleCurator),
		"can_search": canSearch(c), "is_admin": c.HasRole(roleAdmin), "max_classification": maxClassification(c),
	})
}

func (a *API) listCollections(w http.ResponseWriter, _ *http.Request) {
	httpx.JSON(w, http.StatusOK, map[string]any{"collections": collections, "classifications": classifications,
		"min_relevance": a.MinRelevance, "default_min_relevance": a.DefaultMin, "max_file_bytes": MaxFileBytes})
}

// ---------------------------------------------------------------- upload

func parseWhen(s string, def time.Time) (time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return def, nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	if t, err := time.ParseInLocation("2006-01-02", s, time.Local); err == nil {
		return t, nil
	}
	return time.Time{}, fmt.Errorf("data inválida %q (use AAAA-MM-DD ou RFC 3339)", s)
}

func (a *API) upload(w http.ResponseWriter, r *http.Request) {
	c := claimsOf(r)
	if c.Tenant == "" {
		writeErr(w, errNoTenant)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, MaxFileBytes+1<<20)
	if err := r.ParseMultipartForm(1 << 20); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "multipart inválido ou arquivo acima de 5 MB: "+err.Error())
		return
	}
	f, hdr, err := r.FormFile("file")
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "campo file obrigatório")
		return
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxFileBytes+1))
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "falha ao ler o arquivo")
		return
	}
	if len(data) > MaxFileBytes {
		httpx.Error(w, http.StatusRequestEntityTooLarge, "too_large", "arquivo acima de 5 MB")
		return
	}
	name := filepath.Base(strings.ReplaceAll(hdr.Filename, "\\", "/"))
	if len(name) > 200 || name == "." || name == "/" {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "nome de arquivo inválido")
		return
	}
	ext := strings.ToLower(strings.TrimPrefix(filepath.Ext(name), "."))
	if ext == "markdown" {
		ext = "md"
	}
	if !slices.Contains([]string{"pdf", "docx", "txt", "md"}, ext) {
		httpx.Error(w, http.StatusUnsupportedMediaType, "unsupported", "extensão não aceita (PDF, DOCX, TXT, MD)")
		return
	}
	class := r.FormValue("classification")
	if classRank(class) < 0 {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "classification deve ser publico, interno, confidencial ou restrito")
		return
	}
	from, err := parseWhen(r.FormValue("valid_from"), a.now())
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	var until *time.Time
	if s := r.FormValue("valid_until"); strings.TrimSpace(s) != "" {
		t, err := parseWhen(s, time.Time{})
		if err != nil {
			httpx.Error(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		if len(strings.TrimSpace(s)) == 10 { // só a data: vale até o fim do dia
			t = t.Add(24*time.Hour - time.Second)
		}
		if !t.After(from) || !t.After(a.now()) {
			httpx.Error(w, http.StatusBadRequest, "invalid_request", "valid_until precisa ser depois de valid_from e no futuro")
			return
		}
		until = &t
	}
	docID := r.FormValue("document_id")
	title := strings.TrimSpace(r.FormValue("title"))
	coll := r.FormValue("collection")
	owner := strings.TrimSpace(r.FormValue("owner"))
	tags := tagsOf(r.FormValue("tags"))
	if docID != "" && !uuidRe.MatchString(docID) {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "document_id deve ser um UUID")
		return
	}
	if docID == "" {
		if _, ok := collectionByID(coll); !ok {
			httpx.Error(w, http.StatusBadRequest, "invalid_request", "coleção desconhecida")
			return
		}
		if len(title) < 3 || len(title) > 200 {
			httpx.Error(w, http.StatusBadRequest, "invalid_request", "título entre 3 e 200 caracteres")
			return
		}
		if owner == "" {
			owner = c.Username()
		}
	}
	var out *Version
	err = inTenant(r.Context(), a.DB, c.Tenant, func(tx pgx.Tx) error {
		if docID == "" {
			if err := tx.QueryRow(r.Context(), `INSERT INTO documents (tenant, collection, title, owner, tags, created_by)
				VALUES ($1,$2,$3,$4,$5,$6) RETURNING document_id`, c.Tenant, coll, title, owner, tags, c.Username()).Scan(&docID); err != nil {
				return err
			}
		} else {
			// Nova versão de um documento que existe neste tenant (RLS): trava para numerar.
			if err := tx.QueryRow(r.Context(), `SELECT document_id FROM documents WHERE document_id = $1 FOR UPDATE`, docID).Scan(&docID); err != nil {
				return err
			}
			var busy int
			_ = tx.QueryRow(r.Context(), `SELECT count(*) FROM document_versions WHERE document_id = $1 AND status IN
				('received','processing','pending_review','awaiting_second_approval','approved')`, docID).Scan(&busy)
			if busy > 0 {
				return fail(http.StatusConflict, "conflict", "já existe uma versão deste documento em andamento na pipeline")
			}
		}
		var id string
		if err := tx.QueryRow(r.Context(), `INSERT INTO document_versions (document_id, tenant, version_no, status, filename,
			file_type, size_bytes, sha256, classification, valid_from, valid_until, uploaded_by)
			VALUES ($1, $2, (SELECT coalesce(max(version_no), 0) + 1 FROM document_versions WHERE document_id = $1),
			        'received', $3, $4, $5, $6, $7, $8, $9, $10) RETURNING version_id`,
			docID, c.Tenant, name, ext, len(data), sha256Hex(data), class, from, until, c.Username()).Scan(&id); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `INSERT INTO quarantine_files (version_id, tenant, content) VALUES ($1,$2,$3)`, id, c.Tenant, data); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `INSERT INTO jobs (version_id, tenant, kind) VALUES ($1,$2,'process')`, id, c.Tenant); err != nil {
			return err
		}
		v, err := loadVersionTx(r.Context(), tx, id, false)
		if err != nil {
			return err
		}
		if err := addEvent(r.Context(), tx, v, "received", c.Username(), map[string]any{"bytes": len(data), "sha256": v.SHA256}); err != nil {
			return err
		}
		out = v
		return writeDocEvent(r.Context(), tx, actorOf(c), baseChange(v, "received"))
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusAccepted, out)
}

// ---------------------------------------------------------------- leitura

func (a *API) listDocuments(w http.ResponseWriter, r *http.Request) {
	c := claimsOf(r)
	q := r.URL.Query()
	type docItem struct {
		DocumentID string    `json:"document_id"`
		Title      string    `json:"title"`
		Collection string    `json:"collection"`
		Owner      string    `json:"owner"`
		Tags       []string  `json:"tags"`
		CreatedBy  string    `json:"created_by"`
		CreatedAt  time.Time `json:"created_at"`
		Published  *Version  `json:"published"`
		Latest     *Version  `json:"latest"`
		Versions   int       `json:"versions"`
	}
	var out []docItem
	err := inTenant(r.Context(), a.DB, c.Tenant, func(tx pgx.Tx) error {
		args := []any{}
		where := []string{"true"}
		if col := q.Get("collection"); col != "" {
			args = append(args, col)
			where = append(where, fmt.Sprintf("collection = $%d", len(args)))
		}
		if s := strings.TrimSpace(q.Get("q")); s != "" {
			args = append(args, "%"+s+"%")
			where = append(where, fmt.Sprintf("(title ILIKE $%d OR array_to_string(tags, ' ') ILIKE $%d)", len(args), len(args)))
		}
		rows, err := tx.Query(r.Context(), `SELECT document_id, title, collection, owner, tags, created_by, created_at,
			published_version, (SELECT count(*) FROM document_versions v WHERE v.document_id = d.document_id)
			FROM documents d WHERE `+strings.Join(where, " AND ")+` ORDER BY collection, title LIMIT 500`, args...)
		if err != nil {
			return err
		}
		type row struct {
			docItem
			pub *string
		}
		var tmp []row
		for rows.Next() {
			var it row
			if err := rows.Scan(&it.DocumentID, &it.Title, &it.Collection, &it.Owner, &it.Tags, &it.CreatedBy, &it.CreatedAt, &it.pub, &it.Versions); err != nil {
				rows.Close()
				return err
			}
			tmp = append(tmp, it)
		}
		rows.Close()
		for _, it := range tmp {
			if it.pub != nil {
				if v, err := loadVersionTx(r.Context(), tx, *it.pub, false); err == nil {
					it.Published = v
				}
			}
			vs, err := queryVersions(r.Context(), tx, `WHERE v.document_id = $1 ORDER BY v.version_no DESC LIMIT 1`, it.DocumentID)
			if err != nil {
				return err
			}
			if len(vs) > 0 {
				it.Latest = &vs[0]
			}
			out = append(out, it.docItem)
		}
		return nil
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	if out == nil {
		out = []docItem{}
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"documents": out})
}

func (a *API) getDocument(w http.ResponseWriter, r *http.Request, c *auth.Claims, id string) {
	var doc map[string]any
	err := inTenant(r.Context(), a.DB, c.Tenant, func(tx pgx.Tx) error {
		var title, coll, owner, by string
		var tags []string
		var at time.Time
		var pub *string
		if err := tx.QueryRow(r.Context(), `SELECT title, collection, owner, tags, created_by, created_at, published_version
			FROM documents WHERE document_id = $1`, id).Scan(&title, &coll, &owner, &tags, &by, &at, &pub); err != nil {
			return err
		}
		vs, err := queryVersions(r.Context(), tx, `WHERE v.document_id = $1 ORDER BY v.version_no DESC`, id)
		if err != nil {
			return err
		}
		doc = map[string]any{"document_id": id, "title": title, "collection": coll, "owner": owner, "tags": tags,
			"created_by": by, "created_at": at, "published_version": pub, "versions": vs}
		return nil
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, doc)
}

func (a *API) listVersions(w http.ResponseWriter, r *http.Request) {
	c := claimsOf(r)
	q := r.URL.Query()
	where := []string{"true"}
	args := []any{}
	if s := q.Get("status"); s != "" {
		args = append(args, strings.Split(s, ","))
		where = append(where, fmt.Sprintf("v.status = ANY($%d)", len(args)))
	}
	// Contribuidor só vê os próprios envios; curador vê os do tenant inteiro.
	if q.Get("mine") == "true" || !c.HasRole(roleCurator) {
		args = append(args, c.Username())
		where = append(where, fmt.Sprintf("v.uploaded_by = $%d", len(args)))
	}
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	var out []Version
	err := inTenant(r.Context(), a.DB, c.Tenant, func(tx pgx.Tx) error {
		var err error
		out, err = queryVersions(r.Context(), tx, `WHERE `+strings.Join(where, " AND ")+
			fmt.Sprintf(` ORDER BY v.uploaded_at DESC LIMIT %d`, limit), args...)
		return err
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"versions": out})
}

func (a *API) getVersion(w http.ResponseWriter, r *http.Request, c *auth.Claims, id string) {
	var out map[string]any
	err := inTenant(r.Context(), a.DB, c.Tenant, func(tx pgx.Tx) error {
		v, err := loadVersionTx(r.Context(), tx, id, false)
		if err != nil {
			return err
		}
		if !c.HasRole(roleCurator) && v.UploadedBy != c.Username() {
			return fail(http.StatusForbidden, "forbidden", "só o curador ou quem enviou vê esta versão")
		}
		var text *string
		_ = tx.QueryRow(r.Context(), `SELECT extracted_text FROM document_versions WHERE version_id = $1`, id).Scan(&text)
		alerts := []Alert{}
		rows, err := tx.Query(r.Context(), `SELECT alert_id, kind, severity, rule, detail, excerpt, status, resolved_by,
			resolution_note, resolved_at FROM version_alerts WHERE version_id = $1 ORDER BY
			CASE severity WHEN 'high' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END, alert_id`, id)
		if err != nil {
			return err
		}
		for rows.Next() {
			var al Alert
			if err := rows.Scan(&al.AlertID, &al.Kind, &al.Severity, &al.Rule, &al.Detail, &al.Excerpt, &al.Status,
				&al.ResolvedBy, &al.ResolutionNote, &al.ResolvedAt); err != nil {
				rows.Close()
				return err
			}
			alerts = append(alerts, al)
		}
		rows.Close()
		approvals := []Approval{}
		rows, err = tx.Query(r.Context(), `SELECT approver, note, digest, approved_at FROM version_approvals
			WHERE version_id = $1 ORDER BY approved_at`, id)
		if err != nil {
			return err
		}
		for rows.Next() {
			var p Approval
			if err := rows.Scan(&p.Approver, &p.Note, &p.Digest, &p.ApprovedAt); err != nil {
				rows.Close()
				return err
			}
			approvals = append(approvals, p)
		}
		rows.Close()
		events := []Event{}
		rows, err = tx.Query(r.Context(), `SELECT step, actor, detail, at FROM version_events WHERE version_id = $1 ORDER BY id`, id)
		if err != nil {
			return err
		}
		for rows.Next() {
			var e Event
			if err := rows.Scan(&e.Step, &e.Actor, &e.Detail, &e.At); err != nil {
				rows.Close()
				return err
			}
			events = append(events, e)
		}
		rows.Close()
		chunks := []Chunk{}
		rows, err = tx.Query(r.Context(), `SELECT chunk_id, ord, text, sha256 FROM chunks WHERE version_id = $1 ORDER BY ord`, id)
		if err != nil {
			return err
		}
		for rows.Next() {
			var ch Chunk
			if err := rows.Scan(&ch.ChunkID, &ch.Ord, &ch.Text, &ch.SHA256); err != nil {
				rows.Close()
				return err
			}
			chunks = append(chunks, ch)
		}
		rows.Close()
		out = map[string]any{"version": v, "extracted_text": text, "alerts": alerts, "approvals": approvals,
			"events": events, "chunks": chunks, "can_approve": a.approvalBlock(v, c, alerts) == ""}
		if b := a.approvalBlock(v, c, alerts); b != "" {
			out["approval_blocked"] = b
		}
		return nil
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, out)
}

// approvalBlock diz por que este curador não pode aprovar a versão agora ("" = pode).
func (a *API) approvalBlock(v *Version, c *auth.Claims, alerts []Alert) string {
	switch {
	case !c.HasRole(roleCurator):
		return "só curadores aprovam"
	case v.Status != stPendingReview && v.Status != stAwaitingSecond:
		return "a versão não está aguardando aprovação (" + v.Status + ")"
	case v.UploadedBy == c.Username():
		return "quem enviou o documento não pode aprová-lo"
	case slices.Contains(v.Approvals, c.Username()):
		return "você já aprovou esta versão: falta outro curador (quatro olhos)"
	case v.ValidUntil != nil && !v.ValidUntil.After(a.now()):
		return "a vigência já terminou"
	}
	n := v.OpenAlerts
	if alerts != nil {
		n = 0
		for _, al := range alerts {
			if al.Status == "open" {
				n++
			}
		}
	}
	if n > 0 {
		return fmt.Sprintf("há %d alerta(s) aberto(s): resolva cada um (com nota) ou rejeite o documento", n)
	}
	return ""
}

// ---------------------------------------------------------------- curadoria

type noteBody struct {
	Note   string `json:"note"`
	Reason string `json:"reason"`
}

func (n noteBody) text() string {
	if strings.TrimSpace(n.Reason) != "" {
		return strings.TrimSpace(n.Reason)
	}
	return strings.TrimSpace(n.Note)
}

func (a *API) resolveAlert(w http.ResponseWriter, r *http.Request, c *auth.Claims, id string) {
	alertID, err := strconv.ParseInt(r.PathValue("alert"), 10, 64)
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "alerta inválido")
		return
	}
	var body noteBody
	if !httpx.DecodeJSON(w, r, &body, 8<<10) {
		return
	}
	if len([]rune(body.text())) < 5 {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "nota obrigatória (mínimo 5 caracteres): por que o alerta pode ser resolvido")
		return
	}
	var out *Version
	err = inTenant(r.Context(), a.DB, c.Tenant, func(tx pgx.Tx) error {
		v, err := loadVersionTx(r.Context(), tx, id, true)
		if err != nil {
			return err
		}
		if v.Status != stPendingReview && v.Status != stAwaitingSecond {
			return fail(http.StatusConflict, "conflict", "a versão não está em revisão (%s)", v.Status)
		}
		if v.UploadedBy == c.Username() {
			return fail(http.StatusForbidden, "forbidden", "quem enviou o documento não resolve os alertas dele")
		}
		var kind, rule string
		if err := tx.QueryRow(r.Context(), `UPDATE version_alerts SET status = 'resolved', resolved_by = $3, resolution_note = $4,
			resolved_at = now() WHERE version_id = $1 AND alert_id = $2 AND status = 'open' RETURNING kind, rule`,
			id, alertID, c.Username(), body.text()).Scan(&kind, &rule); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return fail(http.StatusNotFound, "not_found", "alerta aberto não encontrado")
			}
			return err
		}
		if err := addEvent(r.Context(), tx, v, "alert_resolved", c.Username(), map[string]any{"alerta": alertID, "tipo": kind,
			"regra": rule, "nota": body.text()}); err != nil {
			return err
		}
		reason := fmt.Sprintf("alerta %d (%s/%s): %s", alertID, kind, rule, body.text())
		d := baseChange(v, "alert_resolved")
		d.Reason = &reason
		if err := writeDocEvent(r.Context(), tx, actorOf(c), d); err != nil {
			return err
		}
		out, err = loadVersionTx(r.Context(), tx, id, false)
		return err
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, out)
}

func (a *API) approve(w http.ResponseWriter, r *http.Request, c *auth.Claims, id string) {
	var body noteBody
	if !httpx.DecodeJSON(w, r, &body, 8<<10) {
		return
	}
	var out *Version
	err := inTenant(r.Context(), a.DB, c.Tenant, func(tx pgx.Tx) error {
		v, err := loadVersionTx(r.Context(), tx, id, true)
		if err != nil {
			return err
		}
		if b := a.approvalBlock(v, c, nil); b != "" {
			return fail(http.StatusConflict, "approval_blocked", "%s", b)
		}
		at := a.now().UTC()
		digest := sha256Hex([]byte(strings.Join([]string{v.VersionID, v.SHA256, c.Username(), at.Format(time.RFC3339Nano)}, "|")))
		if _, err := tx.Exec(r.Context(), `INSERT INTO version_approvals (version_id, tenant, approver, note, digest, approved_at)
			VALUES ($1,$2,$3,$4,$5,$6)`, id, v.Tenant, c.Username(), body.text(), digest, at); err != nil {
			return err
		}
		approvers := append(slices.Clone(v.Approvals), c.Username())
		next, change := stApproved, "approved"
		if v.RequiresTwo && len(approvers) < 2 {
			next, change = stAwaitingSecond, "first_approval"
		}
		if _, err := tx.Exec(r.Context(), `UPDATE document_versions SET status = $2 WHERE version_id = $1`, id, next); err != nil {
			return err
		}
		if next == stApproved {
			if _, err := tx.Exec(r.Context(), `INSERT INTO jobs (version_id, tenant, kind) VALUES ($1,$2,'publish')`, id, v.Tenant); err != nil {
				return err
			}
		}
		if err := addEvent(r.Context(), tx, v, change, c.Username(), map[string]any{"nota": body.text(), "digest": digest,
			"aprovadores": approvers}); err != nil {
			return err
		}
		v.Status = next
		d := baseChange(v, change)
		d.Approvers, d.ApprovalDigest = approvers, &digest
		if n := body.text(); n != "" {
			d.Reason = &n
		}
		if err := writeDocEvent(r.Context(), tx, actorOf(c), d); err != nil {
			return err
		}
		out, err = loadVersionTx(r.Context(), tx, id, false)
		return err
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, out)
}

func (a *API) reject(w http.ResponseWriter, r *http.Request, c *auth.Claims, id string) {
	var body noteBody
	if !httpx.DecodeJSON(w, r, &body, 8<<10) {
		return
	}
	reason := body.text()
	if len([]rune(reason)) < 10 {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "motivo obrigatório (mínimo 10 caracteres)")
		return
	}
	var out *Version
	err := inTenant(r.Context(), a.DB, c.Tenant, func(tx pgx.Tx) error {
		v, err := loadVersionTx(r.Context(), tx, id, true)
		if err != nil {
			return err
		}
		if !slices.Contains([]string{stPendingReview, stAwaitingSecond, stPublishFailed}, v.Status) {
			return fail(http.StatusConflict, "conflict", "só versões em revisão podem ser rejeitadas (%s)", v.Status)
		}
		if _, err := tx.Exec(r.Context(), `UPDATE document_versions SET status = $2, rejected_by = $3, rejected_reason = $4
			WHERE version_id = $1`, id, stRejected, c.Username(), reason); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `DELETE FROM quarantine_files WHERE version_id = $1`, id); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `UPDATE jobs SET status = 'done' WHERE version_id = $1 AND status = 'pending'`, id); err != nil {
			return err
		}
		if err := addEvent(r.Context(), tx, v, "rejected", c.Username(), map[string]any{"motivo": reason}); err != nil {
			return err
		}
		v.Status = stRejected
		d := baseChange(v, "rejected")
		d.Reason = &reason
		if err := writeDocEvent(r.Context(), tx, actorOf(c), d); err != nil {
			return err
		}
		out, err = loadVersionTx(r.Context(), tx, id, false)
		return err
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, out)
}

// retire encerra a vigência da versão em vigor agora (sai da busca na hora).
func (a *API) retire(w http.ResponseWriter, r *http.Request, c *auth.Claims, id string) {
	var body noteBody
	if !httpx.DecodeJSON(w, r, &body, 8<<10) {
		return
	}
	reason := body.text()
	if len([]rune(reason)) < 10 {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "motivo obrigatório (mínimo 10 caracteres)")
		return
	}
	var out *Version
	err := inTenant(r.Context(), a.DB, c.Tenant, func(tx pgx.Tx) error {
		v, err := loadVersionTx(r.Context(), tx, id, true)
		if err != nil {
			return err
		}
		if v.Status != stPublished {
			return fail(http.StatusConflict, "conflict", "só a versão publicada pode ter a vigência encerrada (%s)", v.Status)
		}
		now := a.now()
		if !now.After(v.ValidFrom) {
			now = v.ValidFrom.Add(time.Second)
		}
		if _, err := tx.Exec(r.Context(), `UPDATE document_versions SET status = $2, valid_until = $3 WHERE version_id = $1`, id, stRetired, now); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `UPDATE chunks SET active = false, valid_until = $2 WHERE version_id = $1`, id, now); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `UPDATE documents SET published_version = NULL WHERE document_id = $1 AND published_version = $2`,
			v.DocumentID, id); err != nil {
			return err
		}
		if err := addEvent(r.Context(), tx, v, "retired", c.Username(), map[string]any{"motivo": reason}); err != nil {
			return err
		}
		v.Status, v.ValidUntil = stRetired, &now
		d := baseChange(v, "retired")
		d.Reason = &reason
		if err := writeDocEvent(r.Context(), tx, actorOf(c), d); err != nil {
			return err
		}
		out, err = loadVersionTx(r.Context(), tx, id, false)
		return err
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, out)
}

// retry recoloca na fila a publicação que falhou (ex.: OpenAI fora do ar).
func (a *API) retry(w http.ResponseWriter, r *http.Request, c *auth.Claims, id string) {
	var out *Version
	err := inTenant(r.Context(), a.DB, c.Tenant, func(tx pgx.Tx) error {
		v, err := loadVersionTx(r.Context(), tx, id, true)
		if err != nil {
			return err
		}
		if v.Status != stPublishFailed {
			return fail(http.StatusConflict, "conflict", "só publicações que falharam podem ser repetidas (%s)", v.Status)
		}
		if _, err := tx.Exec(r.Context(), `UPDATE document_versions SET status = $2 WHERE version_id = $1`, id, stApproved); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `INSERT INTO jobs (version_id, tenant, kind) VALUES ($1,$2,'publish')`, id, v.Tenant); err != nil {
			return err
		}
		if err := addEvent(r.Context(), tx, v, "publish_retry", c.Username(), nil); err != nil {
			return err
		}
		out, err = loadVersionTx(r.Context(), tx, id, false)
		return err
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, out)
}

// rollback volta o documento para uma versão anterior já publicada (com embeddings).
func (a *API) rollback(w http.ResponseWriter, r *http.Request, c *auth.Claims, docID string) {
	var body struct {
		VersionID string `json:"version_id"`
		Reason    string `json:"reason"`
	}
	if !httpx.DecodeJSON(w, r, &body, 8<<10) {
		return
	}
	reason := strings.TrimSpace(body.Reason)
	if !uuidRe.MatchString(body.VersionID) || len([]rune(reason)) < 10 {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "version_id (UUID) e reason (mínimo 10 caracteres) obrigatórios")
		return
	}
	var out *Version
	err := inTenant(r.Context(), a.DB, c.Tenant, func(tx pgx.Tx) error {
		var cur *string
		if err := tx.QueryRow(r.Context(), `SELECT published_version FROM documents WHERE document_id = $1 FOR UPDATE`, docID).Scan(&cur); err != nil {
			return err
		}
		t, err := loadVersionTx(r.Context(), tx, body.VersionID, true)
		if err != nil {
			return err
		}
		if t.DocumentID != docID {
			return fail(http.StatusBadRequest, "invalid_request", "a versão não é deste documento")
		}
		if t.Status != stSuperseded && t.Status != stArchived {
			return fail(http.StatusConflict, "conflict", "só versões já publicadas e substituídas voltam (%s)", t.Status)
		}
		var missing int
		_ = tx.QueryRow(r.Context(), `SELECT count(*) FROM chunks WHERE version_id = $1 AND embedding IS NULL`, t.VersionID).Scan(&missing)
		if missing > 0 {
			return fail(http.StatusConflict, "conflict", "a versão alvo não tem embeddings")
		}
		if cur != nil {
			cv, err := loadVersionTx(r.Context(), tx, *cur, true)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(r.Context(), `UPDATE chunks SET active = false WHERE version_id = $1`, *cur); err != nil {
				return err
			}
			if _, err := tx.Exec(r.Context(), `UPDATE document_versions SET status = $2 WHERE version_id = $1`, *cur, stArchived); err != nil {
				return err
			}
			if err := addEvent(r.Context(), tx, cv, "archived", c.Username(), map[string]any{"rollback_para": t.VersionNo, "motivo": reason}); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(r.Context(), `UPDATE chunks SET active = true WHERE version_id = $1`, t.VersionID); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `UPDATE document_versions SET status = $2 WHERE version_id = $1`, t.VersionID, stPublished); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `UPDATE documents SET published_version = $2 WHERE document_id = $1`, docID, t.VersionID); err != nil {
			return err
		}
		if err := addEvent(r.Context(), tx, t, "rolled_back", c.Username(), map[string]any{"motivo": reason}); err != nil {
			return err
		}
		t.Status = stPublished
		d := baseChange(t, "rolled_back")
		d.Reason, d.PreviousID = &reason, cur
		if err := writeDocEvent(r.Context(), tx, actorOf(c), d); err != nil {
			return err
		}
		out, err = loadVersionTx(r.Context(), tx, t.VersionID, false)
		return err
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, out)
}

// ---------------------------------------------------------------- tenants (admin)

func (a *API) listTenants(w http.ResponseWriter, r *http.Request) {
	rows, err := a.DB.Query(r.Context(), `SELECT tenant_id, name, created_by, created_at FROM tenants ORDER BY tenant_id`)
	if err != nil {
		writeErr(w, err)
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, name, by string
		var at time.Time
		if err := rows.Scan(&id, &name, &by, &at); err != nil {
			writeErr(w, err)
			return
		}
		out = append(out, map[string]any{"tenant_id": id, "name": name, "created_by": by, "created_at": at})
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"tenants": out})
}

var tenantRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,39}$`)

func (a *API) createTenant(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TenantID string `json:"tenant_id"`
		Name     string `json:"name"`
	}
	if !httpx.DecodeJSON(w, r, &body, 4<<10) {
		return
	}
	if !tenantRe.MatchString(body.TenantID) || strings.TrimSpace(body.Name) == "" {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "tenant_id (a-z, 0-9, _ ou -) e name obrigatórios")
		return
	}
	tag, err := a.DB.Exec(r.Context(), `INSERT INTO tenants (tenant_id, name, created_by) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING`,
		body.TenantID, strings.TrimSpace(body.Name), claimsOf(r).Username())
	if err != nil {
		writeErr(w, err)
		return
	}
	if tag.RowsAffected() == 0 {
		httpx.Error(w, http.StatusConflict, "conflict", "tenant já existe")
		return
	}
	httpx.JSON(w, http.StatusCreated, map[string]string{"tenant_id": body.TenantID, "name": body.Name})
}
