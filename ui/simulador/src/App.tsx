import { useCallback, useEffect, useState } from "react";
import { api, ApiError, type Me, type Run, type Scenario } from "./api/client";
import { ExecucaoView } from "./views/Execucao";
import { CenariosView } from "./views/Cenarios";
import { ContasView } from "./views/Contas";
import { LogView } from "./views/Log";
import { PlacarView } from "./views/Placar";

type Tab = "execucao" | "cenarios" | "contas" | "log" | "placar";
const tabs: { id: Tab; label: string }[] = [
  { id: "execucao", label: "Execução" },
  { id: "cenarios", label: "Cenários" },
  { id: "contas", label: "Contas" },
  { id: "log", label: "Log ao vivo" },
  { id: "placar", label: "Placar" },
];

export function App() {
  const [me, setMe] = useState<Me | null | undefined>(undefined);
  const [tab, setTab] = useState<Tab>("execucao");
  const [scenarios, setScenarios] = useState<Scenario[]>([]);
  const [runs, setRuns] = useState<Run[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api.me().then(setMe).catch((e) => (e instanceof ApiError && e.status === 401 ? setMe(null) : setError(String(e))));
  }, []);

  const refreshRuns = useCallback(async () => {
    try {
      const list = await api.runs();
      setRuns(list);
      setSelected((cur) => cur ?? list[0]?.run_id ?? null);
    } catch (e) {
      setError(String(e));
    }
  }, []);

  useEffect(() => {
    if (!me?.allowed) return;
    api.scenarios().then(setScenarios).catch((e) => setError(String(e)));
    refreshRuns();
    const t = setInterval(refreshRuns, 3000);
    return () => clearInterval(t);
  }, [me, refreshRuns]);

  if (me === undefined) return <div className="center">Carregando…</div>;
  if (me === null)
    return (
      <div className="center login">
        <h1>SecureBank · Simulador</h1>
        <p>Laboratório de PIX Out simulado. Só em homologação e com o papel Operador de Simulação.</p>
        <a className="button primary" href="/auth/login">
          Entrar com o Keycloak
        </a>
      </div>
    );

  const logout = async () => {
    const r = await api.logout();
    window.location.href = r.logout_url;
  };

  return (
    <div className="app">
      <header>
        <div className="brand">
          SecureBank <span>Simulador</span>
          <span className="badge lab">homologação</span>
        </div>
        <nav>
          {tabs.map((t) => (
            <button key={t.id} className={tab === t.id ? "tab active" : "tab"} onClick={() => setTab(t.id)}>
              {t.label}
            </button>
          ))}
        </nav>
        <div className="user">
          {me.name || me.username}
          <button className="link" onClick={logout}>
            Sair
          </button>
        </div>
      </header>
      {error && (
        <div className="alert" role="alert">
          {error}
          <button className="link" onClick={() => setError(null)}>
            fechar
          </button>
        </div>
      )}
      {!me.allowed ? (
        <main>
          <div className="alert">
            Seu usuário não tem o papel <code>{me.required_role}</code>. Entre com um operador de simulação (ex.:{" "}
            <code>fabio.operador</code>).
          </div>
        </main>
      ) : (
        <main>
          {tab === "execucao" && (
            <ExecucaoView
              scenarios={scenarios}
              runs={runs}
              selected={selected}
              onSelect={(id) => setSelected(id)}
              onChange={refreshRuns}
              onError={setError}
              onOpen={(id, t) => {
                setSelected(id);
                setTab(t);
              }}
            />
          )}
          {tab === "cenarios" && <CenariosView scenarios={scenarios} />}
          {tab === "contas" && <ContasView onError={setError} />}
          {tab === "log" && <LogView runs={runs} selected={selected} onSelect={setSelected} onError={setError} />}
          {tab === "placar" && <PlacarView runs={runs} selected={selected} onSelect={setSelected} onError={setError} />}
        </main>
      )}
    </div>
  );
}

export function RunPicker({ runs, selected, onSelect }: { runs: Run[]; selected: string | null; onSelect: (id: string) => void }) {
  return (
    <label className="picker">
      Execução
      <select value={selected ?? ""} onChange={(e) => onSelect(e.target.value)}>
        {runs.length === 0 && <option value="">nenhuma</option>}
        {runs.map((r) => (
          <option key={r.run_id} value={r.run_id}>
            {new Date(r.started_at).toLocaleString("pt-BR")} · {r.request.mode} · {r.status} · {r.sent} enviadas
          </option>
        ))}
      </select>
    </label>
  );
}
