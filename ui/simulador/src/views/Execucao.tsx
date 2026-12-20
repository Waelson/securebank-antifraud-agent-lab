import { useState } from "react";
import { api, type Run, type RunRequest, type Scenario } from "../api/client";

type Props = {
  scenarios: Scenario[];
  runs: Run[];
  selected: string | null;
  onSelect: (id: string) => void;
  onChange: () => void;
  onError: (e: string) => void;
  onOpen: (id: string, tab: "log" | "placar") => void;
};

export function ExecucaoView({ scenarios, runs, onChange, onError, onOpen }: Props) {
  const [mode, setMode] = useState<"continuous" | "scenarios">("continuous");
  const [tps, setTps] = useState(50);
  const [limit, setLimit] = useState<"total" | "duration" | "none">("total");
  const [total, setTotal] = useState(1000);
  const [duration, setDuration] = useState(60);
  const [fraudRatio, setFraudRatio] = useState(3);
  const [seed, setSeed] = useState<string>("42");
  const [instances, setInstances] = useState(1);
  const [stepUp, setStepUp] = useState<"auto" | "manual">("auto");
  const [chosen, setChosen] = useState<string[]>([]);
  const [accounts, setAccounts] = useState("");
  const [busy, setBusy] = useState(false);

  const active = runs.filter((r) => r.status === "running" || r.status === "paused");

  const start = async () => {
    const req: RunRequest = {
      mode,
      tps,
      seed: seed ? Number(seed) : undefined,
      step_up_mode: stepUp,
      scenario_ids: chosen.length ? chosen : mode === "scenarios" ? scenarios.map((s) => s.id) : undefined,
      fraud_ratio: mode === "continuous" ? fraudRatio / 100 : undefined,
      instances_per_scenario: mode === "scenarios" ? instances : undefined,
      total_transfers: mode === "continuous" && limit === "total" ? total : undefined,
      duration_s: mode === "continuous" && limit === "duration" ? duration : undefined,
    };
    setBusy(true);
    try {
      if (accounts) {
        const [k, v] = accounts.split(":");
        const pop = await api.accounts(`?${k}=${v}&limit=1000`);
        req.account_ids = pop.accounts.map((a) => a.account_id);
      }
      const run = await api.start(req);
      onChange();
      onOpen(run.run_id, "log");
    } catch (e) {
      onError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const act = async (f: () => Promise<unknown>) => {
    try {
      await f();
      onChange();
    } catch (e) {
      onError(String(e));
    }
  };

  const toggle = (id: string) => setChosen((c) => (c.includes(id) ? c.filter((x) => x !== id) : [...c, id]));

  return (
    <div className="grid two">
      <section className="card">
        <h2>Nova execução</h2>
        <div className="form">
          <label>
            Modo
            <select value={mode} onChange={(e) => setMode(e.target.value as typeof mode)}>
              <option value="continuous">Tráfego contínuo + cenários misturados</option>
              <option value="scenarios">Só cenários</option>
            </select>
          </label>
          <label>
            TPS
            <input type="number" min={0.1} max={200} step={1} value={tps} onChange={(e) => setTps(Number(e.target.value))} />
          </label>
          {mode === "continuous" ? (
            <>
              <label>
                Parar por
                <select value={limit} onChange={(e) => setLimit(e.target.value as typeof limit)}>
                  <option value="total">total de transações</option>
                  <option value="duration">duração (s)</option>
                  <option value="none">só quando eu parar</option>
                </select>
              </label>
              {limit === "total" && (
                <label>
                  Transações
                  <input type="number" min={1} max={200000} value={total} onChange={(e) => setTotal(Number(e.target.value))} />
                </label>
              )}
              {limit === "duration" && (
                <label>
                  Duração (s)
                  <input type="number" min={1} value={duration} onChange={(e) => setDuration(Number(e.target.value))} />
                </label>
              )}
              <label>
                Fraude (% das transações)
                <input type="number" min={0} max={50} step={0.5} value={fraudRatio} onChange={(e) => setFraudRatio(Number(e.target.value))} />
              </label>
            </>
          ) : (
            <label>
              Instâncias por cenário
              <input type="number" min={1} max={1000} value={instances} onChange={(e) => setInstances(Number(e.target.value))} />
            </label>
          )}
          <label>
            Seed
            <input value={seed} onChange={(e) => setSeed(e.target.value.replace(/[^0-9]/g, ""))} placeholder="aleatória" />
          </label>
          <label>
            Contas
            <select value={accounts} onChange={(e) => setAccounts(e.target.value)}>
              <option value="">todas</option>
              <option value="segment:varejo">só varejo</option>
              <option value="segment:alta_renda">só alta renda</option>
              <option value="segment:pj">só PJ</option>
              <option value="role:vitima">só vítimas</option>
            </select>
          </label>
          <label>
            Step-up
            <select value={stepUp} onChange={(e) => setStepUp(e.target.value as typeof stepUp)}>
              <option value="auto">automático (resposta do YAML)</option>
              <option value="manual">manual (botões no log)</option>
            </select>
          </label>
        </div>
        <fieldset>
          <legend>Cenários {chosen.length === 0 && <small>(nenhum marcado = todos)</small>}</legend>
          {scenarios.map((s) => (
            <label key={s.id} className="check">
              <input type="checkbox" checked={chosen.includes(s.id)} onChange={() => toggle(s.id)} />
              <span className={s.label === "fraud" ? "tag fraud" : "tag legit"}>{s.label === "fraud" ? "fraude" : "legítima"}</span>
              {s.name}
            </label>
          ))}
        </fieldset>
        <button className="button primary" disabled={busy} onClick={start}>
          Iniciar
        </button>
      </section>

      <section className="card">
        <h2>Execuções</h2>
        {active.length > 0 && <p className="muted">{active.length} em andamento</p>}
        <table>
          <thead>
            <tr>
              <th>Início</th>
              <th>Modo</th>
              <th>Status</th>
              <th className="num">Enviadas</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {runs.map((r) => (
              <tr key={r.run_id}>
                <td>{new Date(r.started_at).toLocaleString("pt-BR")}</td>
                <td>
                  {r.request.mode === "continuous" ? "contínuo" : "cenários"} · {r.request.tps} TPS · seed {r.request.seed}
                </td>
                <td>
                  <span className={"status " + r.status}>{r.status}</span>
                </td>
                <td className="num">{r.sent.toLocaleString("pt-BR")}</td>
                <td className="actions">
                  {r.status === "running" && <button onClick={() => act(() => api.pause(r.run_id))}>Pausar</button>}
                  {r.status === "paused" && <button onClick={() => act(() => api.resume(r.run_id))}>Retomar</button>}
                  {(r.status === "running" || r.status === "paused") && (
                    <button onClick={() => act(() => api.stop(r.run_id))}>Parar</button>
                  )}
                  <button onClick={() => onOpen(r.run_id, "log")}>Log</button>
                  <button onClick={() => onOpen(r.run_id, "placar")}>Placar</button>
                  {r.status !== "running" && r.status !== "paused" && r.status !== "discarded" && (
                    <button
                      className="danger"
                      title="Apaga o log desta execução no simulador. O razão do core e a auditoria não são apagados."
                      onClick={() => act(() => api.discard(r.run_id))}
                    >
                      Descartar
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </div>
  );
}
