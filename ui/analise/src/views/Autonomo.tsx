import { useCallback, useEffect, useState } from "react";
import { api, dt, type AgentMetrics, type MEDUsage, type WorkerStatus } from "../api/client";
import { go } from "../App";

// Fase 6: o agente autônomo visto pelo gestor e pelo analista. Três fontes, cada uma com a
// sua verdade: a API de casos (investigações, dossiês e MEDs do agente), o worker (o que
// consumiu desde que subiu, cota, kill switch) e a execução do MED (limite diário no Redis).
export function AutonomoView({ onError }: { onError: (e: string) => void }) {
  const [m, setM] = useState<AgentMetrics | null>(null);
  const [w, setW] = useState<WorkerStatus | null>(null);
  const [u, setU] = useState<MEDUsage | null>(null);
  const [hours, setHours] = useState(24);

  const load = useCallback(() => {
    api.agentMetrics(hours).then(setM).catch((e) => onError(String(e)));
    api.workerStatus().then(setW).catch(() => setW(null));
    api.medUsage().then(setU).catch(() => setU(null));
  }, [hours, onError]);

  useEffect(() => {
    load();
    const t = setInterval(load, 5000);
    return () => clearInterval(t);
  }, [load]);

  const med = m?.med;
  const dos = m?.dossiers;
  return (
    <div className="grid politica">
      <div>
        <div className="card">
          <h3>Agente autônomo</h3>
          <div className="metrics">
            <Metric label="Worker" value={w?.enabled ? "ligado" : "desligado"} warn={!w?.enabled}
              hint={w?.enabled ? `cota: ${w.quota?.remaining}/${w.quota?.per_hour} por hora` : (w?.deny ?? []).join("; ")} />
            <Metric label="MED automático" value={u?.enabled ? "ligado" : "desligado"} warn={!u?.enabled}
              hint={u ? `revisão ${u.policy_revision}` : "serviço do MED indisponível"} />
            <Metric label={`Limite diário (${u?.date ?? "–"})`} value={u ? `${u.used}/${u.limit ?? "–"}` : "–"} hint={u?.error} />
          </div>
        </div>
        <div className="card">
          <div className="toolbar">
            <h3>Resultados</h3>
            <label className="picker">
              Janela
              <select value={hours} onChange={(e) => setHours(Number(e.target.value))}>
                {[1, 24, 168].map((h) => (
                  <option key={h} value={h}>
                    {h === 1 ? "1 hora" : h === 24 ? "24 horas" : "7 dias"}
                  </option>
                ))}
              </select>
            </label>
          </div>
          <div className="metrics">
            <Metric label="Investigações" value={sum(m?.investigations)} hint={fmt(m?.investigations)} />
            <Metric label="Dossiês" value={dos?.total ?? 0} hint={`${dos?.incomplete ?? 0} incompletos`} />
            <Metric label="Confiança média" value={dos?.avg_confidence == null ? "–" : `${Math.round(dos.avg_confidence * 100)}%`} />
            <Metric label="MED executado" value={med?.executed ?? 0} />
            <Metric label="MED negado (fica com o analista)" value={med?.denied ?? 0} />
            <Metric label="Contestados" value={med?.contested ?? 0} warn={(med?.contested ?? 0) > 0}
              hint={`taxa ${Math.round((med?.contest_rate ?? 0) * 100)}%`} />
          </div>
          <h4>Recomendação do agente</h4>
          <p className="muted">{fmt(dos?.by_recommendation) || "nenhum dossiê na janela"}</p>
          <h4>Por que a política negou</h4>
          {(med?.top_deny_reasons?.length ?? 0) === 0 ? (
            <p className="muted">Nenhuma negação na janela.</p>
          ) : (
            <table className="dense">
              <tbody>
                {med!.top_deny_reasons!.map((r) => (
                  <tr key={r.reason}>
                    <td>{r.reason}</td>
                    <td className="num">{r.count}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>
      <div>
        <div className="card">
          <h3>Últimos eventos do worker</h3>
          {!w?.configured ? (
            <p className="muted">Worker não configurado neste ambiente.</p>
          ) : (
            <>
              <p className="muted small">
                {w.agent_version} · recebidos {w.received} · investigados {w.investigated} · propostas {w.proposed} · falhas{" "}
                {w.failed} · DLQ {w.dlq} · ignorados {fmt(w.skipped) || "0"}
                {w.last_error && <> · último erro: {w.last_error}</>}
              </p>
              <table className="dense">
                <tbody>
                  {(w.last_cases ?? []).map((c) => (
                    <tr key={c.case_id + c.at} className="clickable" onClick={() => go(`/caso/${c.case_id}`)}>
                      <td>{dt(c.at)}</td>
                      <td>
                        <b>{c.case_number}</b>
                      </td>
                      <td>{c.outcome === "skipped" ? <span className="muted">{c.reason}</span> : c.recommendation}</td>
                      <td>
                        {c.med?.status === "executed" && <span className="tag fraud">MED {c.med.protocolo}</span>}
                        {c.med?.status === "denied" && (
                          <span className="tag warn" title={(c.med.motivos ?? []).join("; ")}>
                            negado
                          </span>
                        )}
                        {c.med?.status === "not_proposed" && <span className="muted small">{c.med.reason}</span>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </>
          )}
        </div>
      </div>
    </div>
  );
}

function Metric({ label, value, hint, warn }: { label: string; value: string | number; hint?: string; warn?: boolean }) {
  return (
    <div className="metric">
      <span className="muted small">{label}</span>
      <b className={warn ? "warn" : ""}>{value}</b>
      {hint && <span className="muted small">{hint}</span>}
    </div>
  );
}

const sum = (o?: Record<string, number>) => Object.values(o ?? {}).reduce((a, b) => a + b, 0);
const fmt = (o?: Record<string, number>) =>
  Object.entries(o ?? {})
    .map(([k, v]) => `${k}: ${v}`)
    .join(" · ");
