// Coluna do agente assistido (fase 5). O agente só lê, sempre em nome do analista logado
// (token exchange) e só dentro do caso aberto. Ele recomenda; quem decide é o analista.
// Cada afirmação traz as refs que uma ferramenta devolveu (o validador já tirou as
// inventadas); a legenda troca os pseudônimos pelo que a tela do caso já mostra.
import { useCallback, useEffect, useState, type ReactElement } from "react";
import {
  api,
  ApiError,
  dt,
  type AgentOutput,
  type AgentRun,
  type AgentToolCall,
  type ChatAnswer,
  type Dossier,
} from "../api/client";

const recLabel: Record<string, string> = {
  provavel_fraude: "Provável fraude",
  provavel_legitimo: "Provável legítimo",
  inconclusivo: "Inconclusivo",
};

const tipLabel: Record<string, string> = {
  conta_laranja: "conta laranja",
  falsa_central: "falsa central",
  account_takeover: "account takeover",
  pequenas_em_sequencia: "pequenas em sequência",
  recebedor_novo_madrugada: "recebedor novo de madrugada",
  outra: "outra",
  nenhuma: "nenhuma",
};

type Props = { id: string; onError: (e: string) => void };

export function Agente({ id, onError }: Props) {
  const [outs, setOuts] = useState<AgentOutput[]>([]);
  const [legend, setLegend] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState<"dossie" | "chat" | null>(null);
  const [last, setLast] = useState<AgentRun | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [q, setQ] = useState("");
  const [showCalls, setShowCalls] = useState(false);

  const load = useCallback(() => {
    api
      .agentOutputs(id)
      .then((r) => {
        setOuts(r.outputs ?? []);
        setLegend(r.legend ?? {});
      })
      .catch((e) => onError(String(e)));
  }, [id, onError]);

  useEffect(load, [load]);

  const fail = (e: unknown) => {
    if (e instanceof ApiError && e.status === 403) setErr(`Negado: ${e.message}`);
    else if (e instanceof ApiError) setErr(`O agente falhou (${e.status}): ${e.message}`);
    else setErr(String(e));
  };

  const dossie = async () => {
    setBusy("dossie");
    setErr(null);
    try {
      setLast(await api.agentDossier(id));
      load();
    } catch (e) {
      fail(e);
    } finally {
      setBusy(null);
    }
  };

  const chats = outs.filter((o) => o.kind === "chat").slice().reverse();
  const dossier = outs.find((o) => o.kind === "dossier");

  const ask = async () => {
    const pergunta = q.trim();
    if (!pergunta) return;
    setBusy("chat");
    setErr(null);
    const historico = chats.slice(-4).map((c) => ({ pergunta: c.question ?? "", resposta: (c.content as ChatAnswer).resposta ?? "" }));
    try {
      setLast(await api.agentChat(id, pergunta, historico));
      setQ("");
      load();
    } catch (e) {
      fail(e);
    } finally {
      setBusy(null);
    }
  };

  const ref = (r: string) => <Ref key={r} r={r} legend={legend} />;

  return (
    <section className="card agent">
      <h3>
        Agente investigador <span className="tag muted-tag">só leitura · sem autonomia</span>
      </h3>
      <div className="agent-actions">
        <button onClick={dossie} disabled={busy !== null}>
          {busy === "dossie" ? "Investigando…" : dossier ? "Refazer dossiê" : "Gerar dossiê"}
        </button>
        {last && (
          <span className="muted small">
            {last.model} · {(last.duration_ms / 1000).toFixed(1)} s · {last.citations.invalid} citação(ões) inválida(s) removida(s)
            {last.langfuse_url && (
              <>
                {" · "}
                <a href={last.langfuse_url} target="_blank" rel="noreferrer">
                  Langfuse
                </a>
              </>
            )}
          </span>
        )}
      </div>
      {err && <p className="error small">{err}</p>}

      {!dossier ? (
        <p className="muted">Nenhum dossiê ainda. O agente consulta o caso, o cliente, o recebedor, o aparelho e as políticas, e cita cada evidência.</p>
      ) : (
        <DossierView o={dossier} refEl={ref} />
      )}

      {dossier && (
        <>
          <button className="link small" onClick={() => setShowCalls(!showCalls)}>
            {showCalls ? "▾" : "▸"} Sequência de chamadas ({dossier.tool_calls.length})
          </button>
          {showCalls && <Calls calls={dossier.tool_calls} />}
        </>
      )}

      <h4>Perguntar ao agente</h4>
      <div className="chat">
        {chats.map((c) => {
          const a = c.content as ChatAnswer;
          return (
            <div key={c.output_id} className="chat-turn">
              <div className="chat-q">{c.question}</div>
              <div className={"chat-a" + (a.recusou ? " refused" : "")}>
                {a.resposta} <span className="refs">{a.citacoes.map(ref)}</span>
                <div className="muted small">
                  {c.on_behalf_of ? `em nome de ${c.on_behalf_of}` : c.actor_client} · {dt(c.created_at)}
                  {c.tool_calls.some((t) => t.denied) && <b className="warn"> · consulta negada pela política</b>}
                </div>
              </div>
            </div>
          );
        })}
      </div>
      <div className="chat-input">
        <input
          value={q}
          placeholder="Ex.: o cliente já tinha pago este recebedor?"
          maxLength={2000}
          onChange={(e) => setQ(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && ask()}
          disabled={busy !== null}
        />
        <button onClick={ask} disabled={busy !== null || !q.trim()}>
          {busy === "chat" ? "…" : "Enviar"}
        </button>
      </div>
    </section>
  );
}

function DossierView({ o, refEl }: { o: AgentOutput; refEl: (r: string) => ReactElement }) {
  const d = o.content as Dossier;
  const conf = Math.round((d.confianca ?? 0) * 100);
  return (
    <div className="dossier">
      <div className="dossier-head">
        <span className={"rec " + d.recomendacao}>{recLabel[d.recomendacao] ?? d.recomendacao}</span>
        <span className="conf" title="confiança do agente nas evidências">
          <span className="conf-bar" style={{ width: `${conf}%` }} /> {conf}%
        </span>
        <span className="muted small">tipologia: {tipLabel[d.tipologia_provavel] ?? d.tipologia_provavel}</span>
      </div>
      {o.status !== "complete" && <p className="warn small">Dossiê incompleto: {d.erro ?? "o agente não concluiu"}</p>}
      <p>{d.resumo}</p>
      <h4>Achados</h4>
      <ul className="findings">
        {d.achados.map((a, i) => (
          <li key={i}>
            {a.texto} <span className="refs">{a.citacoes.map(refEl)}</span>
          </li>
        ))}
      </ul>
      {d.politicas.length > 0 && (
        <>
          <h4>Políticas aplicáveis</h4>
          <ul className="findings">
            {d.politicas.map((a, i) => (
              <li key={i}>
                {a.texto} <span className="refs">{a.citacoes.map(refEl)}</span>
              </li>
            ))}
          </ul>
        </>
      )}
      {d.lacunas.length > 0 && (
        <>
          <h4>Lacunas</h4>
          <ul className="muted small">
            {d.lacunas.map((l, i) => (
              <li key={i}>{l}</li>
            ))}
          </ul>
        </>
      )}
      {d.proximos_passos.length > 0 && (
        <>
          <h4>Próximos passos sugeridos</h4>
          <ul className="small">
            {d.proximos_passos.map((l, i) => (
              <li key={i}>{l}</li>
            ))}
          </ul>
        </>
      )}
      <p className="muted small">
        {o.model} · {o.agent_version} · {o.prompt_version} · {o.citations_total} citações ({o.citations_invalid} inválidas
        removidas) · {o.on_behalf_of ? `em nome de ${o.on_behalf_of}` : o.actor_client} · {dt(o.created_at)}
      </p>
    </div>
  );
}

function Ref({ r, legend }: { r: string; legend: Record<string, string> }) {
  const [kind, val] = r.split(/:(.*)/s);
  const token = val?.split(/[#@]/)[0] ?? "";
  const shown = legend[token] ?? (kind === "doc" ? val : token);
  return (
    <code className={"ref ref-" + kind} title={r}>
      {kind}:{shown}
    </code>
  );
}

function Calls({ calls }: { calls: AgentToolCall[] }) {
  return (
    <table className="dense calls">
      <tbody>
        {calls.map((c, i) => (
          <tr key={i} className={c.denied ? "denied" : c.ok ? "" : "failed"}>
            <td className="num muted">{i + 1}</td>
            <td>
              <code>
                {c.server}/{c.tool}
              </code>
            </td>
            <td className="num">{c.latency_ms.toFixed(0)} ms</td>
            <td>{c.denied ? "negada" : c.ok ? `${c.refs.length} refs` : "erro"}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
