package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"

	"go.opentelemetry.io/otel"

	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/auth"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/httpx"
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/opax"
)

// API serve os bundles e a alteração do data.config.
type API struct {
	Store   *Store
	Dir     string
	Key     string
	Clients []string // clients de serviço que podem baixar bundles

	mu    sync.Mutex
	cache map[string]cached
}

type cached struct {
	revision string
	body     []byte
}

func (a *API) Register(mux *http.ServeMux, v *auth.Verifier) {
	mux.Handle("GET /bundles/{file}", v.Middleware()(http.HandlerFunc(a.bundle)))
	read := v.Middleware("gestor_risco", "supervisor", "analista_n1", "analista_n2", "auditor")
	manage := v.Middleware("gestor_risco")
	mux.Handle("GET /policy/{bundle}", read(http.HandlerFunc(a.get)))
	mux.Handle("POST /policy/{bundle}/proposals", manage(http.HandlerFunc(a.propose)))
	mux.Handle("POST /policy/proposals/{id}/approve", manage(http.HandlerFunc(a.decide(true))))
	mux.Handle("POST /policy/proposals/{id}/reject", manage(http.HandlerFunc(a.decide(false))))
	// Fase 6: kill switch (gestor de risco ou supervisor, sem quatro olhos).
	mux.Handle("POST /policy/{bundle}/kill-switch", v.Middleware("gestor_risco", "supervisor")(http.HandlerFunc(a.killSwitch)))
}

func (a *API) killSwitch(w http.ResponseWriter, r *http.Request) {
	d := definitions[r.PathValue("bundle")]
	if d == nil {
		httpx.Error(w, http.StatusNotFound, "not_found", "bundle desconhecido")
		return
	}
	var body struct {
		Switch        string `json:"switch"`
		Justification string `json:"justification"`
	}
	if !httpx.DecodeJSON(w, r, &body, 8<<10) {
		return
	}
	off := d.Switches[body.Switch]
	if off == nil {
		names := make([]string, 0, len(d.Switches))
		for n := range d.Switches {
			names = append(names, n)
		}
		slices.Sort(names)
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "switch deve ser um de: "+strings.Join(names, ", "))
		return
	}
	if len(strings.TrimSpace(body.Justification)) < 10 {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "justificativa obrigatória (mínimo de 10 caracteres)")
		return
	}
	c, _ := auth.FromContext(r.Context())
	out, rev, err := a.Store.KillSwitch(r.Context(), d.Name, off, c.Username(), strings.TrimSpace(body.Justification), a.revisionFor)
	if err != nil {
		writeErr(w, err)
		return
	}
	slog.Warn("kill switch acionado", "bundle", d.Name, "switch", body.Switch, "por", c.Username(), "revisao", rev)
	httpx.JSON(w, http.StatusOK, map[string]any{"version": out, "revision": rev, "switch": body.Switch})
}

func writeErr(w http.ResponseWriter, err error) {
	var he *HTTPError
	if errors.As(err, &he) {
		httpx.Error(w, he.Status, he.Code, he.Message)
		return
	}
	slog.Error("erro interno", "erro", err)
	httpx.Error(w, http.StatusInternalServerError, "internal", "erro interno")
}

func (a *API) seed(ctx context.Context, d *Definition) error {
	// Span próprio: o evento policy.config_changed do data.config inicial precisa de trace_id.
	ctx, span := otel.Tracer(serviceName).Start(ctx, "politicas.seed")
	defer span.End()
	mods, err := d.Sources(a.Dir)
	if err != nil {
		return err
	}
	raw, err := readFile(a.Dir, d.Defaults)
	if err != nil {
		return err
	}
	if err := d.Check(ctx, mods, raw); err != nil {
		return err
	}
	created, err := a.Store.Seed(ctx, d.Name, compact(raw), func(id int64) string { return Revision(d.Name, id, mods, compact(raw)) })
	if created {
		slog.Info("data.config inicial gravado", "bundle", d.Name)
	}
	if err != nil || created || d.Upgrade == nil {
		return err
	}
	act, err := a.Store.Active(ctx, d.Name)
	if err != nil {
		return err
	}
	var cfg, defaults map[string]any
	if err := json.Unmarshal(act.Data, &cfg); err != nil {
		return err
	}
	_ = json.Unmarshal(raw, &defaults)
	if !d.Upgrade(cfg, defaults) {
		return nil
	}
	up, _ := json.Marshal(cfg)
	if err := d.Check(ctx, mods, up); err != nil {
		return fmt.Errorf("atualização do data.config de %s: %w", d.Name, err)
	}
	v, rev, err := a.Store.Upgrade(ctx, d.Name, compact(up), act.ConfigID, a.revisionFor)
	if err == nil && v != nil {
		slog.Info("data.config atualizado para a fase nova (lado seguro)", "bundle", d.Name, "config_id", v.ConfigID, "revisao", rev)
	}
	return err
}

func (a *API) revisionFor(bundle string, id int64, data []byte) string {
	d := definitions[bundle]
	if d == nil {
		return ""
	}
	mods, err := d.Sources(a.Dir)
	if err != nil {
		return ""
	}
	return Revision(bundle, id, mods, compact(data))
}

func compact(raw []byte) []byte {
	var b bytes.Buffer
	if json.Compact(&b, raw) != nil {
		return raw
	}
	return b.Bytes()
}

// current monta (ou reaproveita) o bundle da versão ativa.
func (a *API) current(ctx context.Context, d *Definition) (cached, *ConfigVersion, map[string]string, error) {
	mods, err := d.Sources(a.Dir)
	if err != nil {
		return cached{}, nil, nil, err
	}
	act, err := a.Store.Active(ctx, d.Name)
	if err != nil {
		return cached{}, nil, nil, err
	}
	rev := Revision(d.Name, act.ConfigID, mods, compact(act.Data))
	a.mu.Lock()
	c, ok := a.cache[d.Name]
	a.mu.Unlock()
	if ok && c.revision == rev {
		return c, act, mods, nil
	}
	var cfg map[string]any
	if err := json.Unmarshal(act.Data, &cfg); err != nil {
		return cached{}, nil, nil, err
	}
	var buf bytes.Buffer
	if err := opax.Build(&buf, rev, d.Roots, mods, cfg, a.Key); err != nil {
		return cached{}, nil, nil, err
	}
	c = cached{revision: rev, body: buf.Bytes()}
	a.mu.Lock()
	a.cache[d.Name] = c
	a.mu.Unlock()
	return c, act, mods, nil
}

func (a *API) bundle(w http.ResponseWriter, r *http.Request) {
	c, _ := auth.FromContext(r.Context())
	if !slices.Contains(a.Clients, c.AuthorizedParty) {
		httpx.Error(w, http.StatusForbidden, "forbidden", "client sem acesso aos bundles")
		return
	}
	name, ok := strings.CutSuffix(r.PathValue("file"), ".tar.gz")
	d := definitions[name]
	if !ok || d == nil {
		httpx.Error(w, http.StatusNotFound, "not_found", "bundle desconhecido")
		return
	}
	b, _, _, err := a.current(r.Context(), d)
	if err != nil {
		writeErr(w, err)
		return
	}
	etag := `"` + b.revision + `"`
	w.Header().Set("ETag", etag)
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", "application/gzip")
	_, _ = w.Write(b.body)
}

func (a *API) get(w http.ResponseWriter, r *http.Request) {
	d := definitions[r.PathValue("bundle")]
	if d == nil {
		httpx.Error(w, http.StatusNotFound, "not_found", "bundle desconhecido")
		return
	}
	b, act, mods, err := a.current(r.Context(), d)
	if err != nil {
		writeErr(w, err)
		return
	}
	hist, err := a.Store.List(r.Context(), d.Name, 30)
	if err != nil {
		writeErr(w, err)
		return
	}
	switches := make([]string, 0, len(d.Switches))
	for n := range d.Switches {
		switches = append(switches, n)
	}
	slices.Sort(switches)
	httpx.JSON(w, http.StatusOK, map[string]any{"bundle": d.Name, "package": d.Package, "revision": b.revision,
		"active": act, "versions": hist, "rego": mods, "switches": switches})
}

func (a *API) propose(w http.ResponseWriter, r *http.Request) {
	d := definitions[r.PathValue("bundle")]
	if d == nil {
		httpx.Error(w, http.StatusNotFound, "not_found", "bundle desconhecido")
		return
	}
	var body struct {
		Config        json.RawMessage `json:"config"`
		Justification string          `json:"justification"`
	}
	if !httpx.DecodeJSON(w, r, &body, 64<<10) {
		return
	}
	if len(strings.TrimSpace(body.Justification)) < 10 {
		httpx.Error(w, http.StatusBadRequest, "invalid_request", "justificativa obrigatória (mínimo de 10 caracteres)")
		return
	}
	mods, err := d.Sources(a.Dir)
	if err != nil {
		writeErr(w, err)
		return
	}
	if err := d.Check(r.Context(), mods, body.Config); err != nil {
		httpx.Error(w, http.StatusUnprocessableEntity, "invalid_config", err.Error())
		return
	}
	c, _ := auth.FromContext(r.Context())
	p, err := a.Store.Propose(r.Context(), d.Name, compact(body.Config), c.Username(), strings.TrimSpace(body.Justification))
	if err != nil {
		writeErr(w, err)
		return
	}
	slog.Info("proposta de data.config", "bundle", d.Name, "config_id", p.ConfigID, "por", p.ProposedBy)
	httpx.JSON(w, http.StatusCreated, p)
}

func (a *API) decide(approve bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			httpx.Error(w, http.StatusBadRequest, "invalid_request", "id inválido")
			return
		}
		var body struct {
			Note string `json:"note"`
		}
		if r.ContentLength != 0 && !httpx.DecodeJSON(w, r, &body, 8<<10) {
			return
		}
		c, _ := auth.FromContext(r.Context())
		out, rev, err := a.Store.Decide(r.Context(), id, approve, c.Username(), strings.TrimSpace(body.Note), a.revisionFor)
		if err != nil {
			writeErr(w, err)
			return
		}
		slog.Info("proposta de data.config decidida", "bundle", out.Bundle, "config_id", out.ConfigID, "aprovada", approve,
			"por", c.Username(), "revisao", rev)
		httpx.JSON(w, http.StatusOK, map[string]any{"version": out, "revision": rev})
	}
}

func readFile(dir, name string) ([]byte, error) { return os.ReadFile(filepath.Join(dir, name)) }
