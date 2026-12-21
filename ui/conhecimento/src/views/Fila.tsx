import { useEffect, useState } from "react";
import { api, classLabel, dt, StatusPill, type Version } from "../api/client";
import { go, type Ctx } from "../App";

const queue = ["pending_review", "awaiting_second_approval", "publish_failed"];

// Fila do curador: versões aguardando revisão, com alertas abertos e quatro olhos.
export function FilaView({ ctx }: { ctx: Ctx }) {
  const [items, setItems] = useState<Version[] | null>(null);
  const [recent, setRecent] = useState<Version[]>([]);
  useEffect(() => {
    const load = () => {
      api.versions(queue).then((r) => setItems(r.versions)).catch(ctx.onError);
      api
        .versions(["received", "processing", "approved", "rejected_auto"])
        .then((r) => setRecent(r.versions.slice(0, 15)))
        .catch(ctx.onError);
    };
    load();
    const t = setInterval(load, 5000);
    return () => clearInterval(t);
  }, [ctx.onError]);

  return (
    <>
      <section className="card">
        <h2>
          Fila do curador <span className="count">{items?.length ?? "…"}</span>
        </h2>
        <p className="muted small">
          Revise o texto extraído (já mascarado), os chunks e os alertas. Nenhum alerta pode ficar aberto na aprovação. Coleções
          críticas e documentos com alerta alto de injection precisam de um segundo curador. Quem enviou não aprova.
        </p>
        <table>
          <thead>
            <tr>
              <th>Documento</th>
              <th>Coleção</th>
              <th>Classificação</th>
              <th>Enviado por</th>
              <th>Status</th>
              <th>Alertas</th>
            </tr>
          </thead>
          <tbody>
            {items?.map((v) => (
              <tr key={v.version_id} className="clickable" onClick={() => go("/versao/" + v.version_id)}>
                <td>
                  {v.title} <span className="muted small">v{v.version_no}</span>
                </td>
                <td>{v.collection}</td>
                <td>{classLabel[v.classification]}</td>
                <td>
                  {v.uploaded_by}
                  <div className="muted small">{dt(v.uploaded_at)}</div>
                </td>
                <td>
                  <StatusPill v={v} />
                  {v.requires_two_approvals && (
                    <div className="small muted">
                      quatro olhos · {v.approved_by.length}/2 {v.approved_by.length > 0 && `(${v.approved_by.join(", ")})`}
                    </div>
                  )}
                </td>
                <td>{v.open_alerts > 0 ? <span className="warn">{v.open_alerts} aberto(s)</span> : <span className="muted">nenhum</span>}</td>
              </tr>
            ))}
            {items?.length === 0 && (
              <tr>
                <td colSpan={6} className="muted">
                  Nada aguardando revisão.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </section>
      <section className="card">
        <h2>Na pipeline e rejeitados automaticamente</h2>
        <table className="dense">
          <tbody>
            {recent.map((v) => (
              <tr key={v.version_id} className="clickable" onClick={() => go("/versao/" + v.version_id)}>
                <td>{v.title}</td>
                <td className="small muted">{v.filename}</td>
                <td>
                  <StatusPill v={v} />
                </td>
                <td className="small">{v.rejected_reason}</td>
                <td className="small">{dt(v.uploaded_at)}</td>
              </tr>
            ))}
            {recent.length === 0 && (
              <tr>
                <td className="muted">Nada em andamento.</td>
              </tr>
            )}
          </tbody>
        </table>
      </section>
    </>
  );
}
