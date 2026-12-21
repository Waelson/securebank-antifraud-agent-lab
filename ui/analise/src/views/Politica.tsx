import { useCallback, useEffect, useState } from "react";
import { api, ApiError, brl, dt, segmentLabel, switchLabel, type Bundle, type Me, type PolicyView } from "../api/client";

// Políticas: analista.acoes, med.autonomia (fase 6: limites do MED automático do agente) e
// mcp.ferramentas (ferramentas do agente e kill switch do worker). O Rego vem do Git; o
// data.config muda aqui, com quatro olhos: um gestor de risco propõe e outro aprova. A nova
// revisão chega aos serviços em segundos, sem reiniciar. Desligar (kill switch) não espera o
// segundo aprovador; religar é uma proposta normal.
const bundles: { id: Bundle; label: string }[] = [
  { id: "analista", label: "Ações do analista" },
  { id: "autonomia", label: "Autonomia do agente (MED)" },
  { id: "mcp", label: "Ferramentas do agente" },
];

export function PoliticaView({ me, onError }: { me: Me; onError: (e: string) => void }) {
  const [bundle, setBundle] = useState<Bundle>("analista");
  return (
    <div>
      <div className="toolbar">
        <div className="segmented">
          {bundles.map((b) => (
            <button key={b.id} className={bundle === b.id ? "tab active" : "tab"} onClick={() => setBundle(b.id)}>
              {b.label}
            </button>
          ))}
        </div>
      </div>
      <BundleView key={bundle} bundle={bundle} me={me} onError={onError} />
    </div>
  );
}

function BundleView({ bundle, me, onError }: { bundle: Bundle; me: Me; onError: (e: string) => void }) {
  const [p, setP] = useState<PolicyView | null>(null);
  const [draft, setDraft] = useState("");
  const [just, setJust] = useState("");
  const [note, setNote] = useState("");
  const [msg, setMsg] = useState<string | null>(null);
  const [showRego, setShowRego] = useState(false);
  const [ksJust, setKsJust] = useState("");
  const gestor = me.roles.includes("gestor_risco");
  const podeDesligar = gestor || me.roles.includes("supervisor");

  const load = useCallback(() => {
    api
      .policy(bundle)
      .then((v) => {
        setP(v);
        setDraft((cur) => cur || JSON.stringify(v.active.config, null, 2));
      })
      .catch((e) => onError(String(e)));
  }, [bundle, onError]);

  useEffect(() => {
    load();
    const t = setInterval(load, 5000);
    return () => clearInterval(t);
  }, [load]);

  if (!p) return <div className="muted">Carregando política…</div>;
  const cfg = p.active.config as Record<string, any>;
  const pending = p.versions.filter((v) => v.status === "proposed");

  const propose = async () => {
    setMsg(null);
    let parsed: unknown;
    try {
      parsed = JSON.parse(draft);
    } catch (e) {
      setMsg("JSON inválido: " + String(e));
      return;
    }
    try {
      const v = await api.propose(parsed, just, bundle);
      setMsg(`Proposta #${v.config_id} registrada. Outro gestor de risco precisa aprovar.`);
      setJust("");
      load();
    } catch (e) {
      setMsg(e instanceof ApiError ? e.message : String(e));
    }
  };

  const killSwitch = async (sw: string) => {
    setMsg(null);
    try {
      const r = await api.killSwitch(bundle, sw, ksJust);
      setMsg(`${switchLabel[sw] ?? sw} desligado. Revisão ${r.revision}; os serviços param em segundos.`);
      setKsJust("");
      setDraft("");
      load();
    } catch (e) {
      setMsg(e instanceof ApiError ? e.message : String(e));
    }
  };

  const decide = async (id: number, approve: boolean) => {
    setMsg(null);
    try {
      const r = approve ? await api.approve(id, note) : await api.reject(id, note);
      setMsg(approve ? `Aprovada. Nova revisão ${r.revision}; os serviços passam a usá-la em segundos.` : "Proposta rejeitada.");
      setNote("");
      setDraft("");
      load();
    } catch (e) {
      setMsg(e instanceof ApiError ? e.message : String(e));
    }
  };

  return (
    <div className="grid politica">
      <div>
        <div className="card">
          <h3>
            Em vigor <code>{p.revision}</code>
          </h3>
          <p className="muted">
            Pacote <code>{p.package}</code> · data.config #{p.active.config_id} · proposto por {p.active.proposed_by}
            {p.active.approved_by && <> · aprovado por {p.active.approved_by}</>} · {dt(p.active.decided_at ?? p.active.created_at)}
          </p>
          <Resumo bundle={bundle} cfg={cfg} />
          <button className="link" onClick={() => setShowRego((s) => !s)}>
            {showRego ? "Esconder o Rego" : "Ver o Rego (versionado no Git)"}
          </button>
          {showRego &&
            Object.entries(p.rego).map(([name, src]) => (
              <div key={name}>
                <h4>{name}</h4>
                <pre className="code">{src}</pre>
              </div>
            ))}
        </div>
        <div className="card">
          <h3>Histórico</h3>
          <table className="dense">
            <thead>
              <tr>
                <th>#</th>
                <th>Situação</th>
                <th>Proposto por</th>
                <th>Decidido por</th>
                <th>Justificativa</th>
                <th>Quando</th>
              </tr>
            </thead>
            <tbody>
              {p.versions.map((v) => (
                <tr key={v.config_id}>
                  <td>{v.config_id}</td>
                  <td>
                    {versionStatus[v.status ?? ""] ?? v.status}
                    {v.kind === "kill_switch" && <span className="tag warn">kill switch</span>}
                  </td>
                  <td>{v.proposed_by}</td>
                  <td>{v.approved_by ?? "–"}</td>
                  <td>
                    {v.justification}
                    {v.decision_note && <div className="muted">{v.decision_note}</div>}
                  </td>
                  <td>{dt(v.decided_at ?? v.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
      <div>
        {msg && (
          <div className="card result">
            {msg}
            <button className="link" onClick={() => setMsg(null)}>
              fechar
            </button>
          </div>
        )}
        {(p.switches?.length ?? 0) > 0 && (
          <div className="card">
            <h3>Kill switch</h3>
            <p className="muted small">
              Desliga na hora, sem segundo aprovador (gestor de risco ou supervisor). Religar é uma proposta com quatro olhos.
            </p>
            {podeDesligar ? (
              <>
                <input value={ksJust} onChange={(e) => setKsJust(e.target.value)} placeholder="Motivo (mínimo de 10 caracteres)" />
                <div className="switches">
                  {p.switches!.map((sw) => (
                    <button key={sw} className="danger" disabled={ksJust.trim().length < 10} onClick={() => killSwitch(sw)}>
                      Desligar: {switchLabel[sw] ?? sw}
                    </button>
                  ))}
                </div>
              </>
            ) : (
              <p className="muted">Só o gestor de risco ou o supervisor aciona o kill switch.</p>
            )}
          </div>
        )}
        <div className="card">
          <h3>Propostas pendentes</h3>
          {pending.length === 0 && <p className="muted">Nenhuma.</p>}
          {pending.map((v) => (
            <div key={v.config_id} className="proposal">
              <p>
                <b>#{v.config_id}</b> de {v.proposed_by} em {dt(v.created_at)} (base #{v.base_config_id ?? "–"})
              </p>
              <p>{v.justification}</p>
              <Diff before={cfg} after={v.config as Record<string, unknown>} />
              {gestor && (
                <div className="toolbar">
                  <input value={note} onChange={(e) => setNote(e.target.value)} placeholder="Nota da decisão" />
                  <button disabled={v.proposed_by === me.username} onClick={() => decide(v.config_id!, true)}
                    title={v.proposed_by === me.username ? "Quatro olhos: quem propôs não aprova" : ""}>
                    Aprovar
                  </button>
                  <button className="danger" onClick={() => decide(v.config_id!, false)}>
                    Rejeitar
                  </button>
                </div>
              )}
              {v.proposed_by === me.username && <p className="muted small">Quatro olhos: outro gestor de risco precisa aprovar.</p>}
            </div>
          ))}
        </div>
        {gestor ? (
          <div className="card">
            <h3>Propor alteração do data.config</h3>
            <label>
              data.config (JSON)
              <textarea className="code" rows={16} value={draft} onChange={(e) => setDraft(e.target.value)} />
            </label>
            <label>
              Justificativa
              <input value={just} onChange={(e) => setJust(e.target.value)} placeholder="Por que mudar (mínimo de 10 caracteres)" />
            </label>
            <div className="toolbar">
              <button className="button primary" onClick={propose}>
                Propor
              </button>
              <button className="link" onClick={() => setDraft(JSON.stringify(p.active.config, null, 2))}>
                voltar ao que está em vigor
              </button>
            </div>
          </div>
        ) : (
          <p className="muted">Só o gestor de risco propõe e aprova alterações.</p>
        )}
      </div>
    </div>
  );
}

function Resumo({ bundle, cfg }: { bundle: Bundle; cfg: Record<string, any> }) {
  const lig = (v: unknown, off = "desligado (kill switch)") => (v === true ? "habilitado" : <b className="warn">{off}</b>);
  if (bundle === "autonomia") {
    return (
      <table className="dense">
        <tbody>
          <tr>
            <th>MED automático do agente</th>
            <td>{lig(cfg.med_automatico_habilitado)}</td>
          </tr>
          <tr>
            <th>Clients autorizados</th>
            <td>{(cfg.clientes_autorizados ?? []).join(", ")}</td>
          </tr>
          {Object.entries((cfg.limite_valor_centavos ?? {}) as Record<string, number>).map(([seg, v]) => (
            <tr key={seg}>
              <th>Limite de valor · {segmentLabel[seg] ?? seg}</th>
              <td>{brl(v)}</td>
            </tr>
          ))}
          <tr>
            <th>Limite diário</th>
            <td>{cfg.limite_diario} MEDs automáticos</td>
          </tr>
          <tr>
            <th>Confiança composta mínima</th>
            <td>
              {cfg.confianca_minima} (pesos: agente {cfg.pesos?.agente}, evidências {cfg.pesos?.evidencias})
            </td>
          </tr>
          <tr>
            <th>Confiança mínima do agente</th>
            <td>{cfg.confianca_agente_minima}</td>
          </tr>
          <tr>
            <th>Evidências oficiais mínimas</th>
            <td>
              {cfg.evidencias_minimas} sinais (confiança total com {cfg.evidencias_para_confianca_total})
            </td>
          </tr>
          <tr>
            <th>Tipologias permitidas</th>
            <td>{(cfg.tipologias_permitidas ?? []).join(", ")}</td>
          </tr>
        </tbody>
      </table>
    );
  }
  if (bundle === "mcp") {
    return (
      <table className="dense">
        <thead>
          <tr>
            <th>Client</th>
            <th>Modo</th>
            <th>Situação</th>
            <th>Ferramentas</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td colSpan={4}>Todas as ferramentas: {lig(cfg.ferramentas_habilitadas)}</td>
          </tr>
          {Object.entries((cfg.clientes ?? {}) as Record<string, any>).map(([cl, v]) => (
            <tr key={cl}>
              <td>
                <code>{cl}</code>
              </td>
              <td>{v.modo}</td>
              <td>{lig(v.habilitado ?? true)}</td>
              <td className="small">
                {Object.entries((v.ferramentas ?? {}) as Record<string, string[]>)
                  .map(([srv, ts]) => `${srv}: ${ts.join(", ")}`)
                  .join(" · ")}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    );
  }
  return (
    <table className="dense">
      <tbody>
        <tr>
          <th>MED pelo analista</th>
          <td>{lig(cfg.med_analista_habilitado)}</td>
        </tr>
        <tr>
          <th>MFA recente</th>
          <td>até {cfg.mfa_max_idade_s} s</td>
        </tr>
        <tr>
          <th>Justificativa mínima</th>
          <td>{cfg.justificativa_min_caracteres} caracteres</td>
        </tr>
        {Object.entries((cfg.limite_med_n2_centavos ?? {}) as Record<string, number>).map(([seg, v]) => (
          <tr key={seg}>
            <th>Limite MED do N2 · {segmentLabel[seg] ?? seg}</th>
            <td>{brl(v)}</td>
          </tr>
        ))}
        <tr>
          <th>Vínculos (conflito de interesse)</th>
          <td>{Object.keys(cfg.vinculos ?? {}).length} analistas</td>
        </tr>
      </tbody>
    </table>
  );
}

const versionStatus: Record<string, string> = {
  proposed: "proposta",
  active: "em vigor",
  superseded: "substituída",
  rejected: "rejeitada",
};

function Diff({ before, after }: { before: Record<string, unknown>; after: Record<string, unknown> }) {
  const flat = (o: unknown, pre = ""): Record<string, string> => {
    if (o && typeof o === "object" && !Array.isArray(o)) {
      return Object.entries(o as Record<string, unknown>).reduce(
        (acc, [k, v]) => ({ ...acc, ...flat(v, pre ? `${pre}.${k}` : k) }),
        {} as Record<string, string>,
      );
    }
    return { [pre]: JSON.stringify(o) };
  };
  const a = flat(before);
  const b = flat(after);
  const keys = [...new Set([...Object.keys(a), ...Object.keys(b)])].filter((k) => a[k] !== b[k]).sort();
  if (keys.length === 0) return <p className="muted">Sem diferença em relação ao que está em vigor.</p>;
  return (
    <table className="dense">
      <tbody>
        {keys.map((k) => (
          <tr key={k}>
            <td>
              <code>{k}</code>
            </td>
            <td className="muted">{a[k] ?? "–"}</td>
            <td>→</td>
            <td>
              <b>{b[k] ?? "(removido)"}</b>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
