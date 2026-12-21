import { useCallback, useEffect, useState } from "react";
import { api, classLabel, day, dt, kindLabel, StatusPill, stepLabel, transient, type Alert, type VersionDetail } from "../api/client";
import { go, type Ctx } from "../App";

// Revisão de uma versão: texto extraído (mascarado), chunks, alertas, linha do tempo e ações do curador.
export function RevisaoView({ ctx, id }: { ctx: Ctx; id: string }) {
  const [d, setD] = useState<VersionDetail | null>(null);
  const [tab, setTab] = useState<"texto" | "chunks">("texto");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const load = useCallback(() => api.version(id).then(setD).catch(ctx.onError), [id, ctx.onError]);
  useEffect(() => {
    load();
  }, [load]);
  useEffect(() => {
    if (!d || !transient.includes(d.version.status)) return;
    const t = setTimeout(load, 1500);
    return () => clearTimeout(t);
  }, [d, load]);

  if (!d) return <div className="center">Carregando…</div>;
  const v = d.version;
  const curator = ctx.who.can_curate;
  const inReview = v.status === "pending_review" || v.status === "awaiting_second_approval";
  const act = async (f: () => Promise<unknown>) => {
    setBusy(true);
    try {
      await f();
      setNote("");
      await load();
    } catch (e) {
      ctx.onError(e);
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <div className="toolbar">
        <button className="link" onClick={() => go(curator ? "/fila" : "/envio")}>
          ← voltar
        </button>
        <h2 style={{ margin: 0 }}>
          {v.title} <span className="muted">v{v.version_no}</span>
        </h2>
        <StatusPill v={v} />
        <button className="link" onClick={() => go("/catalogo/" + v.document_id)}>
          ver no catálogo
        </button>
      </div>
      <div className="review-grid">
        <section>
          <div className="card">
            <dl className="wide-dl">
              <dt>Coleção</dt>
              <dd>{v.collection}</dd>
              <dt>Classificação</dt>
              <dd>{classLabel[v.classification]}</dd>
              <dt>Vigência</dt>
              <dd>
                {day(v.valid_from)} até {day(v.valid_until)}
              </dd>
              <dt>Arquivo</dt>
              <dd>
                {v.filename} · {v.file_type.toUpperCase()} · {Math.ceil((v.size_bytes ?? 0) / 1024)} KB
                {v.pages != null && ` · ${v.pages} página(s)`}
              </dd>
              <dt>SHA-256</dt>
              <dd>
                <code>{v.sha256}</code>
              </dd>
              <dt>Enviado por</dt>
              <dd>
                {v.uploaded_by} em {dt(v.uploaded_at)}
              </dd>
              <dt>Dono</dt>
              <dd>{v.owner}</dd>
              <dt>Aprovação</dt>
              <dd>
                {v.requires_two_approvals ? "dois curadores (quatro olhos)" : "um curador"}
                {v.approved_by.length > 0 && ` · aprovado por ${v.approved_by.join(", ")}`}
              </dd>
              {v.embedding_model && (
                <>
                  <dt>Embeddings</dt>
                  <dd>{v.embedding_model}</dd>
                </>
              )}
              {v.rejected_reason && (
                <>
                  <dt>Motivo</dt>
                  <dd className="warn">
                    {v.rejected_reason} ({v.rejected_by})
                  </dd>
                </>
              )}
              {v.last_error && (
                <>
                  <dt>Erro</dt>
                  <dd className="warn">{v.last_error}</dd>
                </>
              )}
            </dl>
          </div>
          <div className="card">
            <h3>
              Alertas da varredura <span className="count">{d.alerts.filter((a) => a.status === "open").length} aberto(s)</span>
            </h3>
            {d.alerts.length === 0 && <p className="muted">Nenhum alerta.</p>}
            {d.alerts.map((a) => (
              <AlertItem key={a.alert_id} a={a} canResolve={curator && inReview && v.uploaded_by !== ctx.who.username}
                onResolve={(n) => act(() => api.resolve(id, a.alert_id, n))} busy={busy} />
            ))}
          </div>
          {curator && (
            <div className="card">
              <h3>Decisão do curador</h3>
              {v.status === "published" ? (
                <>
                  <label>
                    Motivo para encerrar a vigência agora
                    <textarea rows={2} value={note} onChange={(e) => setNote(e.target.value)} />
                  </label>
                  <button className="danger" disabled={busy || note.trim().length < 10} onClick={() => act(() => api.retire(id, note))}>
                    Encerrar vigência
                  </button>
                </>
              ) : v.status === "publish_failed" ? (
                <button disabled={busy} onClick={() => act(() => api.retry(id))}>
                  Tentar publicar de novo
                </button>
              ) : inReview ? (
                <>
                  {d.approval_blocked && <p className="warn small">{d.approval_blocked}</p>}
                  <label>
                    Nota (aprovação) ou motivo (rejeição, mínimo 10 caracteres)
                    <textarea rows={2} value={note} onChange={(e) => setNote(e.target.value)} />
                  </label>
                  <div className="toolbar">
                    <button className="button primary" disabled={busy || !d.can_approve} onClick={() => act(() => api.approve(id, note))}>
                      {v.requires_two_approvals && v.approved_by.length === 0 ? "Aprovar (1º curador)" : "Aprovar e publicar"}
                    </button>
                    <button className="danger" disabled={busy || note.trim().length < 10} onClick={() => act(() => api.reject(id, note))}>
                      Rejeitar
                    </button>
                  </div>
                </>
              ) : (
                <p className="muted">Nada a decidir nesta versão ({v.status}).</p>
              )}
            </div>
          )}
          <div className="card">
            <h3>Linha do tempo</h3>
            <ol className="timeline small">
              {d.events.map((e, i) => (
                <li key={i}>
                  <b>{stepLabel[e.step] ?? e.step}</b> <span className="muted">· {e.actor} · {dt(e.at)}</span>
                  {Object.keys(e.detail).length > 0 && <div className="muted">{fmtDetail(e.detail)}</div>}
                </li>
              ))}
            </ol>
          </div>
        </section>
        <section className="card">
          <div className="toolbar">
            <div className="segmented">
              <button className={tab === "texto" ? "tab active" : "tab"} onClick={() => setTab("texto")}>
                Texto extraído
              </button>
              <button className={tab === "chunks" ? "tab active" : "tab"} onClick={() => setTab("chunks")}>
                Chunks <span className="count">{d.chunks.length}</span>
              </button>
            </div>
            <span className="muted small">dados pessoais já aparecem mascarados ([CPF], [EMAIL]…)</span>
          </div>
          {tab === "texto" ? (
            <pre className="text">{d.extracted_text ?? "(ainda não extraído)"}</pre>
          ) : (
            <div className="scroll">
              {d.chunks.map((c) => (
                <div key={c.chunk_id} className="chunk">
                  <span className="muted">
                    #{c.ord} · {c.text.length} caracteres · sha256 {c.sha256.slice(0, 12)}…
                  </span>
                  {c.text}
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
    </>
  );
}

function fmtDetail(d: Record<string, unknown>) {
  return Object.entries(d)
    .map(([k, v]) => `${k}: ${typeof v === "object" ? JSON.stringify(v) : String(v)}`)
    .join(" · ");
}

function AlertItem({ a, canResolve, onResolve, busy }: { a: Alert; canResolve: boolean; onResolve: (note: string) => void; busy: boolean }) {
  const [note, setNote] = useState("");
  return (
    <div className={`alert-item ${a.severity} ${a.status}`}>
      <div>
        <span className={`sev ${a.severity}`}>{a.severity === "high" ? "alto" : a.severity === "warning" ? "atenção" : "info"}</span>{" "}
        <b>{kindLabel[a.kind] ?? a.kind}</b> <span className="muted small">({a.rule})</span>
      </div>
      <div className="small">{a.detail}</div>
      {a.excerpt && (
        <div className="small">
          trecho: <code>{a.excerpt}</code>
        </div>
      )}
      {a.status === "resolved" ? (
        <div className="small muted">
          resolvido por {a.resolved_by} em {dt(a.resolved_at)}: {a.resolution_note}
        </div>
      ) : (
        canResolve && (
          <div className="toolbar" style={{ marginTop: 6, marginBottom: 0 }}>
            <input style={{ flex: 1 }} placeholder="nota: por que pode ser resolvido" value={note} onChange={(e) => setNote(e.target.value)} />
            <button disabled={busy || note.trim().length < 5} onClick={() => onResolve(note)}>
              Resolver
            </button>
          </div>
        )
      )}
    </div>
  );
}
