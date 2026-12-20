import { useEffect, useRef, useState } from "react";
import { api, brl, decisionLabel, type LogLine, type Run } from "../api/client";
import { RunPicker } from "../App";

const MAX = 500;

type Props = { runs: Run[]; selected: string | null; onSelect: (id: string) => void; onError: (e: string) => void };

export function LogView({ runs, selected, onSelect, onError }: Props) {
  const [lines, setLines] = useState<LogLine[]>([]);
  const [detail, setDetail] = useState<LogLine | null>(null);
  const [connected, setConnected] = useState(false);
  const [onlyFlagged, setOnlyFlagged] = useState(false);
  const [paused, setPaused] = useState(false);
  const pausedRef = useRef(false);
  pausedRef.current = paused;
  const run = runs.find((r) => r.run_id === selected);

  useEffect(() => {
    if (!selected) return;
    let closed = false;
    api.lines(selected, 200).then((l) => !closed && setLines(l)).catch((e) => onError(String(e)));
    const es = new EventSource(`/api/runs/${selected}/stream`);
    es.onopen = () => setConnected(true);
    es.onerror = () => setConnected(false);
    es.addEventListener("transfer", (ev) => {
      if (pausedRef.current) return;
      const line = JSON.parse((ev as MessageEvent).data) as LogLine;
      setLines((cur) => {
        const i = cur.findIndex((x) => x.seq === line.seq);
        if (i >= 0) {
          const next = cur.slice();
          next[i] = line;
          return next;
        }
        return [line, ...cur].slice(0, MAX);
      });
      setDetail((d) => (d && d.seq === line.seq ? line : d));
    });
    return () => {
      closed = true;
      es.close();
      setConnected(false);
    };
  }, [selected, onError]);

  const stepUp = async (l: LogLine, r: "confirm" | "deny") => {
    try {
      const updated = await api.stepUp(l.run_id, l.transfer_id!, r);
      setLines((cur) => cur.map((x) => (x.seq === updated.seq ? { ...x, ...updated } : x)));
    } catch (e) {
      onError(String(e));
    }
  };

  const shown = onlyFlagged ? lines.filter((l) => l.case_expected || l.label === "fraud") : lines;

  return (
    <div className="log">
      <div className="toolbar">
        <RunPicker runs={runs} selected={selected} onSelect={onSelect} />
        <span className={connected ? "dot on" : "dot"} /> {connected ? "ao vivo" : "desconectado"}
        {run && (
          <span className="muted">
            {run.status} · {run.sent} enviadas · {run.answered} respondidas · {run.errors} erros
          </span>
        )}
        <label className="check">
          <input type="checkbox" checked={onlyFlagged} onChange={(e) => setOnlyFlagged(e.target.checked)} /> só fraude ou caso previsto
        </label>
        <button onClick={() => setPaused((p) => !p)}>{paused ? "Continuar rolagem" : "Congelar"}</button>
      </div>
      <div className="split">
        <div className="scroll tall">
          <table className="dense">
            <thead>
              <tr>
                <th>Hora simulada</th>
                <th>Cenário</th>
                <th>Esperado</th>
                <th>Segmento</th>
                <th className="num">Valor</th>
                <th className="num">Score</th>
                <th>Decisão</th>
                <th>Core</th>
                <th className="num">Latência</th>
                <th>Caso</th>
                <th>Trace</th>
              </tr>
            </thead>
            <tbody>
              {shown.map((l) => (
                <tr key={l.seq} className={detail?.seq === l.seq ? "selected" : ""} onClick={() => setDetail(l)}>
                  <td>{new Date(l.simulated_at).toLocaleString("pt-BR", { timeZone: "America/Sao_Paulo" })}</td>
                  <td>{l.scenario_id}</td>
                  <td>
                    <span className={l.label === "fraud" ? "tag fraud" : "tag legit"}>{l.label === "fraud" ? "fraude" : "legítima"}</span>
                  </td>
                  <td>{l.segment}</td>
                  <td className="num">{brl(l.amount_cents)}</td>
                  <td className="num">{l.score == null ? "—" : l.score.toFixed(3)}</td>
                  <td>
                    {l.decision ? (
                      <span className={"decision " + l.decision}>{decisionLabel[l.decision] ?? l.decision}</span>
                    ) : (
                      <span className="decision ERRO">{l.error ?? "—"}</span>
                    )}
                  </td>
                  <td>
                    {l.core_status ?? "—"}
                    {l.core_status === "PENDING_STEP_UP" && l.step_up_mode === "manual" && (
                      <span className="actions" onClick={(e) => e.stopPropagation()}>
                        <button onClick={() => stepUp(l, "confirm")}>Confirmar</button>
                        <button onClick={() => stepUp(l, "deny")}>Negar</button>
                      </span>
                    )}
                  </td>
                  <td className="num">{l.latency_ms.toFixed(1)} ms</td>
                  <td>{l.case_expected ? "abre caso" : ""}</td>
                  <td>
                    <a href={l.jaeger_url} target="_blank" rel="noreferrer" onClick={(e) => e.stopPropagation()}>
                      Jaeger
                    </a>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {detail && <Detail line={detail} onClose={() => setDetail(null)} />}
      </div>
    </div>
  );
}

function Detail({ line: l, onClose }: { line: LogLine; onClose: () => void }) {
  return (
    <aside className="card detail">
      <button className="link close" onClick={onClose} aria-label="Fechar detalhe">
        ✕
      </button>
      <h3>Transação</h3>
      <dl>
        <dt>transfer_id</dt>
        <dd><code>{l.transfer_id ?? "—"}</code></dd>
        <dt>Cenário</dt>
        <dd>{l.scenario_id}{l.instance_id ? ` (${l.instance_id})` : ""}</dd>
        <dt>Esperado</dt>
        <dd>{l.label === "fraud" ? "fraude" : "legítima"}</dd>
        <dt>Valor</dt>
        <dd>{brl(l.amount_cents)} · {l.segment}</dd>
        <dt>Decisão</dt>
        <dd>{l.decision ? decisionLabel[l.decision] : "—"} {l.score != null && `(score ${l.score.toFixed(4)})`}</dd>
        <dt>Estado no core</dt>
        <dd>{l.core_status ?? "—"}{l.step_up_result ? ` · step-up: ${l.step_up_result}` : ""}</dd>
        <dt>Modelo</dt>
        <dd>{l.model_version ?? "—"}</dd>
        <dt>Latência</dt>
        <dd>{l.latency_ms.toFixed(1)} ms no core{l.fraud_latency_ms != null && ` · ${l.fraud_latency_ms.toFixed(1)} ms no antifraude`}</dd>
        <dt>Caso</dt>
        <dd>{l.case_expected ? "abre caso (sistema de análise entra na fase 3)" : "não abre caso"}</dd>
        <dt>Erro</dt>
        <dd>{l.error ?? "—"}</dd>
        <dt>Hora simulada</dt>
        <dd>{new Date(l.simulated_at).toLocaleString("pt-BR", { timeZone: "America/Sao_Paulo" })}</dd>
      </dl>
      <h4>Motivos do score</h4>
      {l.reasons.length === 0 ? (
        <p className="muted">nenhum</p>
      ) : (
        <table className="dense">
          <tbody>
            {l.reasons.map((r) => (
              <tr key={r.feature}>
                <td>{r.feature}</td>
                <td>{String(r.value ?? "")}</td>
                <td className="num">+{r.contribution.toFixed(2)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {l.rules_hit.length > 0 && (
        <>
          <h4>Regras rígidas</h4>
          <p>{l.rules_hit.join(", ")}</p>
        </>
      )}
      <a className="button" href={l.jaeger_url} target="_blank" rel="noreferrer">
        Abrir o trace no Jaeger
      </a>
    </aside>
  );
}
