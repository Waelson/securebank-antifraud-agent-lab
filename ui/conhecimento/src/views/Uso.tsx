import { useEffect, useState } from "react";
import { api, dt, statusLabel, type Usage, type VersionStatus } from "../api/client";
import { go, type Ctx } from "../App";

// Painel de uso do tenant: buscas, acerto, latência, documentos mais citados e perguntas sem resposta.
export function UsoView({ ctx }: { ctx: Ctx }) {
  const [days, setDays] = useState(7);
  const [u, setU] = useState<Usage | null>(null);
  useEffect(() => {
    api.usage(days).then(setU).catch(ctx.onError);
  }, [days, ctx.onError]);
  if (!u) return <div className="center">Carregando…</div>;
  const rate = u.searches ? Math.round(((u.found ?? 0) / u.searches) * 100) : 0;
  const maxDay = Math.max(1, ...(u.per_day ?? []).map((d) => d.searches ?? 0));
  return (
    <>
      <div className="toolbar">
        <h2 style={{ margin: 0 }}>Painel de uso · tenant {u.tenant}</h2>
        <select value={days} onChange={(e) => setDays(Number(e.target.value))}>
          {[1, 7, 30, 90].map((d) => (
            <option key={d} value={d}>
              últimos {d} dia(s)
            </option>
          ))}
        </select>
      </div>
      <div className="stats big">
        <div>
          Buscas<b>{u.searches}</b>
        </div>
        <div>
          Com resultado<b>{rate}%</b>
        </div>
        <div>
          Latência p50<b>{u.latency_p50_ms != null ? `${Math.round(u.latency_p50_ms)} ms` : "–"}</b>
        </div>
        <div>
          Latência p95<b>{u.latency_p95_ms != null ? `${Math.round(u.latency_p95_ms)} ms` : "–"}</b>
        </div>
        <div>
          Documentos em vigor<b>{u.documents_in_force}</b>
        </div>
        <div>
          Chunks em vigor<b>{u.chunks_in_force}</b>
        </div>
        {Object.entries(u.by_actor_type ?? {}).map(([k, n]) => (
          <div key={k}>
            Buscas de {k === "agent" ? "agente" : k === "human" ? "humanos" : k}
            <b>{n}</b>
          </div>
        ))}
      </div>
      <div className="grid cards">
        <section className="card">
          <h3>Buscas por dia</h3>
          <table className="dense">
            <tbody>
              {(u.per_day ?? []).map((d) => (
                <tr key={d.day}>
                  <td className="small">{d.day}</td>
                  <td style={{ width: "60%" }}>
                    <div className="barline">
                      <div className="bar" style={{ width: `${((d.searches ?? 0) / maxDay) * 100}%` }} />
                    </div>
                  </td>
                  <td className="num">
                    {d.found}/{d.searches}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
        <section className="card">
          <h3>Documentos mais citados</h3>
          <table className="dense">
            <tbody>
              {(u.top_documents ?? []).map((t) => (
                <tr key={t.document_id} className="clickable" onClick={() => go("/catalogo/" + t.document_id)}>
                  <td>{t.title}</td>
                  <td className="small muted">{t.collection}</td>
                  <td className="num">{t.hits}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
        <section className="card">
          <h3>Perguntas sem resultado</h3>
          <p className="muted small">Lacunas da base: candidatas a documento novo.</p>
          <table className="dense">
            <tbody>
              {(u.recent_misses ?? []).map((m, i) => (
                <tr key={i}>
                  <td className="small">{m.question_masked}</td>
                  <td className="small muted">
                    {m.caller} · {dt(m.at)}
                  </td>
                  <td className="num small">{m.top_score?.toFixed(2) ?? "–"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
        <section className="card">
          <h3>Versões por status</h3>
          <table className="dense">
            <tbody>
              {Object.entries(u.versions_by_status ?? {}).map(([s, n]) => (
                <tr key={s}>
                  <td>{statusLabel[s as VersionStatus] ?? s}</td>
                  <td className="num">{n}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      </div>
    </>
  );
}
