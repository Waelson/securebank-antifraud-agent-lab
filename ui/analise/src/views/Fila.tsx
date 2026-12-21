import { useCallback, useEffect, useState } from "react";
import { api, brl, decisionLabel, dt, segmentLabel, statusLabel, type CaseList, type Me, type View } from "../api/client";
import { go } from "../App";

const views: { id: View; label: string; count?: string }[] = [
  { id: "queue", label: "Fila" },
  { id: "mine", label: "Meus casos", count: "mine" },
  { id: "unassigned", label: "Sem responsável", count: "open" },
  { id: "escalated", label: "Escalados", count: "escalated" },
  { id: "decided", label: "Decididos", count: "decided" },
  { id: "agent", label: "Agente autônomo" },
  { id: "all", label: "Todos" },
];

export function FilaView({ me, onError }: { me: Me; onError: (e: string) => void }) {
  const [view, setView] = useState<View>("queue");
  const [segment, setSegment] = useState("");
  const [decision, setDecision] = useState("");
  const [data, setData] = useState<CaseList | null>(null);

  const load = useCallback(() => {
    api.cases(view, segment, decision).then(setData).catch((e) => onError(String(e)));
  }, [view, segment, decision, onError]);

  useEffect(() => {
    load();
    const t = setInterval(load, 5000);
    return () => clearInterval(t);
  }, [load]);

  const now = Date.now();
  return (
    <div className="card">
      <div className="toolbar">
        <div className="segmented">
          {views.map((v) => (
            <button key={v.id} className={view === v.id ? "tab active" : "tab"} onClick={() => setView(v.id)}>
              {v.label}
              {v.count && data?.counts[v.count] !== undefined && <span className="count">{data.counts[v.count]}</span>}
            </button>
          ))}
        </div>
        <label className="picker">
          Segmento
          <select value={segment} onChange={(e) => setSegment(e.target.value)}>
            <option value="">todos</option>
            {Object.entries(segmentLabel).map(([k, v]) => (
              <option key={k} value={k}>
                {v}
              </option>
            ))}
          </select>
        </label>
        <label className="picker">
          Decisão do motor
          <select value={decision} onChange={(e) => setDecision(e.target.value)}>
            <option value="">todas</option>
            {["APPROVED_FLAGGED", "STEP_UP", "BLOCKED"].map((d) => (
              <option key={d} value={d}>
                {decisionLabel[d]}
              </option>
            ))}
          </select>
        </label>
        <span className="muted">Ordem: score × valor (prioridade). Atualiza a cada 5 s.</span>
      </div>
      <div className="scroll tall">
        <table className="dense">
          <thead>
            <tr>
              <th>Caso</th>
              <th>Aberto em</th>
              <th>Segmento</th>
              <th className="num">Valor</th>
              <th className="num">Score</th>
              <th>Motor</th>
              <th>Destino</th>
              <th>Situação</th>
              <th>Responsável</th>
              <th>SLA</th>
            </tr>
          </thead>
          <tbody>
            {data?.items.length === 0 && (
              <tr>
                <td colSpan={10} className="muted">
                  Nenhum caso nesta visão. Rode o simulador para gerar transações marcadas.
                </td>
              </tr>
            )}
            {data?.items.map((c) => {
              const late = c.status !== "decided" && new Date(c.sla_due_at).getTime() < now;
              return (
                <tr key={c.case_id} className="clickable" onClick={() => go(`/caso/${c.case_id}`)}>
                  <td>
                    <b>{c.case_number}</b>
                  </td>
                  <td>{dt(c.opened_at)}</td>
                  <td>{segmentLabel[c.segment] ?? c.segment}</td>
                  <td className="num">{brl(c.amount_cents)}</td>
                  <td className="num">{c.score == null ? "–" : c.score.toFixed(2)}</td>
                  <td className={"decision " + c.decision}>{decisionLabel[c.decision] ?? c.decision}</td>
                  <td>
                    <code>{c.destination_masked ?? "–"}</code>
                  </td>
                  <td>
                    {statusLabel[c.status] ?? c.status}
                    {c.outcome && (
                      <span className={"tag " + (c.outcome === "fraud" ? "fraud" : "legit")}>
                        {c.outcome === "fraud" ? "fraude" : "legítima"}
                      </span>
                    )}
                    {c.med_status === "executed" && <span className="tag fraud">MED</span>}
                    {c.decided_by_agent && (
                      <span className="tag agent" title="MED executado pelo agente, dentro dos limites da política">
                        agente{c.agent_contested_by ? " · contestado" : ""}
                      </span>
                    )}
                    {!c.decided_by_agent && c.agent_med_status && c.agent_med_status !== "executed" && (
                      <span className="tag warn" title={(c.agent_med_reasons ?? []).join("; ")}>
                        agente: MED negado
                      </span>
                    )}
                  </td>
                  <td>{c.assignee === me.username ? <b>você</b> : (c.assignee ?? <span className="muted">–</span>)}</td>
                  <td className={late ? "late" : "muted"}>{c.status === "decided" ? "–" : dt(c.sla_due_at)}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
