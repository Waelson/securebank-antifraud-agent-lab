import { useCallback, useEffect, useState } from "react";
import { api, ApiError, brl, dt, segmentLabel, type Me, type PolicyView } from "../api/client";

// Política analista.acoes: o Rego vem do Git; o data.config (limites, kill switch, MFA) muda
// aqui, com quatro olhos: um gestor de risco propõe e outro aprova. A nova revisão chega aos
// serviços em segundos, sem reiniciar.
export function PoliticaView({ me, onError }: { me: Me; onError: (e: string) => void }) {
  const [p, setP] = useState<PolicyView | null>(null);
  const [draft, setDraft] = useState("");
  const [just, setJust] = useState("");
  const [note, setNote] = useState("");
  const [msg, setMsg] = useState<string | null>(null);
  const [showRego, setShowRego] = useState(false);
  const gestor = me.roles.includes("gestor_risco");

  const load = useCallback(() => {
    api
      .policy()
      .then((v) => {
        setP(v);
        setDraft((cur) => cur || JSON.stringify(v.active.config, null, 2));
      })
      .catch((e) => onError(String(e)));
  }, [onError]);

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
      const v = await api.propose(parsed, just);
      setMsg(`Proposta #${v.config_id} registrada. Outro gestor de risco precisa aprovar.`);
      setJust("");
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
          <table className="dense">
            <tbody>
              <tr>
                <th>MED pelo analista</th>
                <td>{cfg.med_analista_habilitado ? "habilitado" : <b className="warn">desligado (kill switch)</b>}</td>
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
                  <td>{versionStatus[v.status ?? ""] ?? v.status}</td>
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
