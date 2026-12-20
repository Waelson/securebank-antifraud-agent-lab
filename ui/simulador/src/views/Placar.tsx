import { useEffect, useState } from "react";
import { api, decisionLabel, type Latency, type Run, type Scoreboard } from "../api/client";
import { RunPicker } from "../App";

const decisions = ["APPROVED", "APPROVED_FLAGGED", "STEP_UP", "BLOCKED", "NOT_EVALUATED", "REJEITADA_NO_CORE", "ERRO"];
const pct = (v: number | null | undefined) => (v == null ? "—" : (v * 100).toFixed(1) + "%");
const ms = (v: number | null | undefined) => (v == null ? "—" : v.toFixed(1) + " ms");
const lat = (l: Latency | undefined) => `${ms(l?.p50_ms)} / ${ms(l?.p99_ms)}`;

type Props = { runs: Run[]; selected: string | null; onSelect: (id: string) => void; onError: (e: string) => void };

export function PlacarView({ runs, selected, onSelect, onError }: Props) {
  const [sb, setSb] = useState<Scoreboard | null>(null);
  const run = runs.find((r) => r.run_id === selected);
  const live = run?.status === "running" || run?.status === "paused";

  useEffect(() => {
    if (!selected) return;
    const load = () => api.scoreboard(selected).then(setSb).catch((e) => onError(String(e)));
    load();
    if (!live) return;
    const t = setInterval(load, 2000);
    return () => clearInterval(t);
  }, [selected, live, onError]);

  if (!sb) return <RunPicker runs={runs} selected={selected} onSelect={onSelect} />;
  const cell = (label: string, d: string) => sb.matrix.find((m) => m.label === label && m.decision === d)?.count ?? 0;

  return (
    <div>
      <div className="toolbar">
        <RunPicker runs={runs} selected={selected} onSelect={onSelect} />
        {live && <span className="muted">atualizando a cada 2 s</span>}
      </div>
      <div className="stats big">
        <div><b>{sb.totals.sent ?? 0}</b> transações</div>
        <div><b>{pct(sb.detection_rate)}</b> fraudes detectadas</div>
        <div><b>{pct(sb.false_positive_rate)}</b> falsos positivos</div>
        <div><b>{lat(sb.latency)}</b> p50 / p99 no core</div>
        <div><b>{lat(sb.fraud_latency)}</b> p50 / p99 no antifraude</div>
        <div><b>{sb.totals.NOT_EVALUATED ?? 0}</b> não avaliadas</div>
        <div><b>{sb.totals.pending_step_up ?? 0}</b> aguardando step-up</div>
      </div>
      <section className="card">
        <h2>Esperado × decidido</h2>
        <p className="muted">Detectada = aprovada e marcada, step-up ou bloqueada. Não avaliadas ficam fora das taxas.</p>
        <table>
          <thead>
            <tr>
              <th>Esperado</th>
              {decisions.map((d) => (
                <th key={d} className="num">{decisionLabel[d]}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {["fraud", "legit"].map((label) => (
              <tr key={label}>
                <th>{label === "fraud" ? "Fraude" : "Legítima"}</th>
                {decisions.map((d) => (
                  <td key={d} className="num">{cell(label, d)}</td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </section>
      <section className="card">
        <h2>Por cenário</h2>
        <table>
          <thead>
            <tr>
              <th>Cenário</th>
              <th>Esperado</th>
              <th className="num">Transações</th>
              <th className="num">Detectadas</th>
              <th className="num">Falsos positivos</th>
              <th className="num">Não avaliadas</th>
              <th className="num">p50 / p99</th>
              <th>Decisões</th>
            </tr>
          </thead>
          <tbody>
            {sb.scenarios.map((s) => (
              <tr key={s.scenario_id}>
                <td>{s.scenario_id}</td>
                <td>{s.label === "fraud" ? "fraude" : "legítima"}</td>
                <td className="num">{s.count}</td>
                <td className="num">{s.label === "fraud" ? s.detected : "—"}</td>
                <td className="num">{s.label === "legit" ? s.false_positives : "—"}</td>
                <td className="num">{s.not_evaluated}</td>
                <td className="num">{lat(s.latency)}</td>
                <td className="muted">
                  {Object.entries(s.by_decision)
                    .map(([d, n]) => `${decisionLabel[d] ?? d}: ${n}`)
                    .join(" · ")}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </div>
  );
}
