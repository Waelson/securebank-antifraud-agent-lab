import { useEffect, useState } from "react";
import { api, classLabel, day, dt, StatusPill, type DocumentFull, type DocumentItem } from "../api/client";
import { go, type Ctx } from "../App";

// Catálogo: documentos do tenant, versão em vigor e histórico de versões com rollback.
export function CatalogoView({ ctx, id }: { ctx: Ctx; id?: string }) {
  const [docs, setDocs] = useState<DocumentItem[]>([]);
  const [col, setCol] = useState("");
  const [q, setQ] = useState("");
  const [doc, setDoc] = useState<DocumentFull | null>(null);
  const [reason, setReason] = useState("");

  useEffect(() => {
    const t = setTimeout(() => api.documents(col, q).then((r) => setDocs(r.documents)).catch(ctx.onError), 250);
    return () => clearTimeout(t);
  }, [col, q, ctx.onError]);
  const loadDoc = () => (id ? api.document(id).then(setDoc).catch(ctx.onError) : setDoc(null));
  useEffect(() => {
    loadDoc();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id]);

  const rollback = async (versionID: string) => {
    if (!doc) return;
    try {
      await api.rollback(doc.document_id, versionID, reason);
      setReason("");
      loadDoc();
    } catch (e) {
      ctx.onError(e);
    }
  };

  return (
    <div className="split">
      <section className="card" style={{ flex: 1 }}>
        <div className="toolbar">
          <h2 style={{ margin: 0 }}>Catálogo · tenant {ctx.who.tenant}</h2>
          <select value={col} onChange={(e) => setCol(e.target.value)}>
            <option value="">todas as coleções</option>
            {ctx.cols.collections.map((c) => (
              <option key={c.id} value={c.id}>
                {c.name}
              </option>
            ))}
          </select>
          <input placeholder="título ou tag" value={q} onChange={(e) => setQ(e.target.value)} />
        </div>
        <table>
          <thead>
            <tr>
              <th>Documento</th>
              <th>Coleção</th>
              <th>Em vigor</th>
              <th>Vigência</th>
              <th>Mais recente</th>
            </tr>
          </thead>
          <tbody>
            {docs.map((d) => (
              <tr key={d.document_id} className={d.document_id === id ? "clickable selected" : "clickable"} onClick={() => go("/catalogo/" + d.document_id)}>
                <td>
                  {d.title}
                  <div className="muted small">
                    {d.owner} · {d.tags.join(", ")}
                  </div>
                </td>
                <td>{d.collection}</td>
                <td>
                  {d.published ? (
                    <>
                      v{d.published.version_no} <StatusPill v={d.published} />
                    </>
                  ) : (
                    <span className="muted">nenhuma</span>
                  )}
                </td>
                <td className="small">{d.published ? `${day(d.published.valid_from)} até ${day(d.published.valid_until)}` : "–"}</td>
                <td>{d.latest && d.latest.version_id !== d.published?.version_id && <StatusPill v={d.latest} />}</td>
              </tr>
            ))}
            {docs.length === 0 && (
              <tr>
                <td colSpan={5} className="muted">
                  Nenhum documento.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </section>
      {doc && (
        <section className="card detail" style={{ width: 460 }}>
          <button className="link close" onClick={() => go("/catalogo")}>
            fechar
          </button>
          <h3>{doc.title}</h3>
          <p className="muted small">
            {doc.collection} · criado por {doc.created_by} em {dt(doc.created_at)}
          </p>
          <button onClick={() => go("/envio/" + doc.document_id)}>Enviar nova versão</button>
          <h4>Versões</h4>
          {ctx.who.can_curate && (
            <label>
              Motivo do rollback (mínimo 10 caracteres)
              <input value={reason} onChange={(e) => setReason(e.target.value)} />
            </label>
          )}
          <table className="dense">
            <tbody>
              {doc.versions.map((v) => (
                <tr key={v.version_id}>
                  <td>
                    <button className="link" onClick={() => go("/versao/" + v.version_id)}>
                      v{v.version_no}
                    </button>
                  </td>
                  <td>
                    <StatusPill v={v} />
                    <div className="small muted">
                      {classLabel[v.classification]} · {day(v.valid_from)} até {day(v.valid_until)}
                    </div>
                  </td>
                  <td className="small">
                    {v.uploaded_by}
                    {v.approved_by.length > 0 && <div className="muted">aprov.: {v.approved_by.join(", ")}</div>}
                  </td>
                  <td>
                    {ctx.who.can_curate && (v.status === "superseded" || v.status === "archived") && (
                      <button disabled={reason.trim().length < 10} onClick={() => rollback(v.version_id)}>
                        Voltar para esta
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}
    </div>
  );
}
