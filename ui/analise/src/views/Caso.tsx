import { Fragment, useCallback, useEffect, useState } from "react";
import {
  api,
  ApiError,
  brl,
  decisionLabel,
  dt,
  segmentLabel,
  statusLabel,
  stepUpURL,
  typologyLabel,
  type AuditRecord,
  type AutonomyInfo,
  type CaseDetail,
  type Me,
  type PolicyDecision,
  type Typology,
} from "../api/client";
import { go } from "../App";
import { Agente } from "./Agente";
import { Grafo } from "./Grafo";

type Props = { id: string; me: Me; onError: (e: string) => void; onMe: () => void };

export function CasoView({ id, me, onError, onMe }: Props) {
  const [d, setD] = useState<CaseDetail | null>(null);
  const [tab, setTab] = useState<"caso" | "auditoria">("caso");

  const load = useCallback(() => {
    api.detail(id).then(setD).catch((e) => onError(String(e)));
  }, [id, onError]);

  useEffect(() => {
    load();
    const t = setInterval(load, 10000);
    return () => clearInterval(t);
  }, [load]);

  if (!d) return <div className="muted">Carregando caso…</div>;
  const c = d.case;
  const t = d.transfer;

  return (
    <div>
      <div className="toolbar">
        <button className="link" onClick={() => go("/fila")}>
          ← Fila
        </button>
        <h2 className="case-title">
          {c.case_number}
          <span className={"decision " + c.decision}>{decisionLabel[c.decision] ?? c.decision}</span>
          <span className="status-pill">{statusLabel[c.status] ?? c.status}</span>
          {c.outcome && (
            <span className={"tag " + (c.outcome === "fraud" ? "fraud" : "legit")}>
              {c.outcome === "fraud" ? "fraude confirmada" : "legítima"}
            </span>
          )}
          {c.med_protocol && <span className="tag fraud">MED {c.med_protocol}</span>}
        </h2>
        <span className="muted">
          {segmentLabel[c.segment] ?? c.segment} · {brl(c.amount_cents)} · score {c.score?.toFixed(3) ?? "–"} · modelo{" "}
          {c.model_version ?? "–"} · aberto {dt(c.opened_at)} · SLA {dt(c.sla_due_at)} · responsável{" "}
          {c.assignee ?? "ninguém"}
        </span>
        <div className="segmented right">
          <button className={tab === "caso" ? "tab active" : "tab"} onClick={() => setTab("caso")}>
            Investigação
          </button>
          <button className={tab === "auditoria" ? "tab active" : "tab"} onClick={() => setTab("auditoria")}>
            Trilha de auditoria
          </button>
        </div>
      </div>

      <SeloAgente detail={d} onDone={load} onError={onError} />

      {tab === "auditoria" ? (
        <Auditoria id={id} detail={d} onError={onError} />
      ) : (
        <div className="case-grid">
          {/* Coluna 1: contexto */}
          <section className="card">
            <h3>Contexto</h3>
            <h4>Transferência</h4>
            <dl>
              <dt>Pedida em</dt>
              <dd>{dt(t?.requested_at)}</dd>
              <dt>Valor</dt>
              <dd>{brl(c.amount_cents)}</dd>
              <dt>Destino</dt>
              <dd>
                <code>{t?.destination_masked ?? d.recipient.key_masked}</code>
              </dd>
              <dt>Situação</dt>
              <dd>{t?.final_status ?? "–"}</dd>
              <dt>Step-up</dt>
              <dd>{t?.step_up_result ?? "–"}</dd>
              <dt>Aparelho</dt>
              <dd>
                <code>{t?.device_id ?? "–"}</code>
              </dd>
              <dt>Trace</dt>
              <dd>
                <code>{c.trace_id ?? t?.trace_id ?? "–"}</code>
              </dd>
            </dl>
            <h4>Cliente</h4>
            <dl>
              <dt>Cliente</dt>
              <dd>
                <code>{d.customer.customer_id}</code>
              </dd>
              <dt>Conta aberta</dt>
              <dd>{dt(d.customer.account_created_at)}</dd>
              <dt>PIX em 30 dias</dt>
              <dd>{d.customer.transfers_30d}</dd>
              <dt>Valor médio</dt>
              <dd>{d.customer.avg_amount_cents == null ? "–" : brl(Math.round(d.customer.avg_amount_cents))}</dd>
              <dt>Aparelho já visto</dt>
              <dd>{d.customer.device_seen_before ? "sim" : <b className="warn">não</b>}</dd>
              <dt>Destino já usado</dt>
              <dd>{d.customer.payee_seen_before ? "sim" : <b className="warn">não</b>}</dd>
              <dt>Outros casos</dt>
              <dd>
                {d.customer.other_open_cases} abertos · {d.customer.confirmed_fraud_cases} fraude
              </dd>
            </dl>
            <h4>Recebedor</h4>
            <dl>
              <dt>Chave</dt>
              <dd>
                <code>{d.recipient.key_masked}</code> {d.recipient.key_type && <span className="muted">({d.recipient.key_type})</span>}
              </dd>
              <dt>Idade da chave</dt>
              <dd>
                {d.recipient.key_age_days == null ? (
                  "–"
                ) : d.recipient.key_age_days < 7 ? (
                  <b className="warn">{d.recipient.key_age_days.toFixed(1)} dias</b>
                ) : (
                  `${d.recipient.key_age_days.toFixed(0)} dias`
                )}
              </dd>
              <dt>Titular</dt>
              <dd>{d.recipient.holder_type ?? "–"}</dd>
              <dt>Recebeu em 24 h</dt>
              <dd>
                {d.recipient.received_24h} PIX · {brl(d.recipient.received_24h_cents ?? 0)} · {d.recipient.distinct_senders} pagadores
              </dd>
              <dt>Casos da chave</dt>
              <dd>
                {d.recipient.cases_open} abertos · {d.recipient.cases_fraud} fraude
              </dd>
            </dl>
            <h4>Linha do tempo do cliente</h4>
            <table className="dense">
              <tbody>
                {d.timeline.map((it) => (
                  <tr key={it.transfer_id} className={it.is_case_transfer ? "selected" : ""}>
                    <td>{dt(it.requested_at)}</td>
                    <td className="num">{brl(it.amount_cents ?? 0)}</td>
                    <td className={"decision " + (it.decision ?? "")}>{decisionLabel[it.decision ?? ""] ?? it.decision ?? "–"}</td>
                    <td>
                      <code>{it.destination_masked}</code>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>

          {/* Coluna 2: evidências */}
          <section className="card">
            <h3>Evidências</h3>
            <h4>Por que o modelo marcou (SHAP)</h4>
            <Shap reasons={t?.reasons ?? []} />
            {(t?.rules_hit?.length ?? 0) > 0 && (
              <p className="muted">
                Regras: {t!.rules_hit!.map((r) => (
                  <code key={r}>{r} </code>
                ))}
              </p>
            )}
            <p className="muted small">
              Modelo {c.model_version ?? "–"} · faixas {c.fraud_policy_version ?? "–"}
            </p>
            <h4>Relacionamentos</h4>
            <Grafo graph={d.graph} />
            <h4>Casos parecidos</h4>
            {d.similar_cases.length === 0 ? (
              <p className="muted">Nenhum.</p>
            ) : (
              <table className="dense">
                <tbody>
                  {d.similar_cases.map((s) => (
                    <tr key={s.case_id} className="clickable" onClick={() => go(`/caso/${s.case_id}`)}>
                      <td>{s.case_number}</td>
                      <td className="muted">{s.link}</td>
                      <td className="num">{brl(s.amount_cents ?? 0)}</td>
                      <td>
                        {s.outcome ? (
                          <span className={"tag " + (s.outcome === "fraud" ? "fraud" : "legit")}>
                            {s.outcome === "fraud" ? (typologyLabel[s.typology as Typology] ?? "fraude") : "legítima"}
                          </span>
                        ) : (
                          (statusLabel[s.status ?? ""] ?? s.status)
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </section>

          {/* Coluna 3: agente assistido (fase 5) */}
          <Agente id={id} onError={onError} />

          <Acoes detail={d} me={me} onDone={load} onError={onError} onMe={onMe} />
        </div>
      )}
    </div>
  );
}

// ---------------------------------------------------------------- agente autônomo (fase 6)

const sinalLabel: Record<string, string> = {
  chave_recente: "chave de destino recente",
  muitos_pagadores: "muitos pagadores distintos em 24 h",
  chave_marcada_dict: "chave marcada no DICT",
  recebedor_com_fraude: "recebedor com fraude confirmada",
  recebedor_novo_para_o_cliente: "recebedor novo para o cliente",
  aparelho_novo: "aparelho novo",
  aparelho_compartilhado: "aparelho compartilhado",
  valor_atipico: "valor atípico para o cliente",
};

function SeloAgente({ detail, onDone, onError }: { detail: CaseDetail; onDone: () => void; onError: (e: string) => void }) {
  const c = detail.case;
  const [just, setJust] = useState("");
  const [busy, setBusy] = useState(false);
  const [deny, setDeny] = useState<string[]>([]);
  if (!c.decided_by_agent && !c.agent_med_status) return null;
  const info = (c.agent_med_info ?? {}) as AutonomyInfo;
  const pct = (v?: number) => (v == null ? "–" : `${Math.round(v * 100)}%`);
  const resumo = (
    <p className="muted small">
      Confiança composta {pct(info.confianca_composta)} (agente {pct(info.confianca_agente)}, evidências oficiais{" "}
      {pct(info.evidencia)}) · sinais: {(info.sinais ?? []).map((x) => sinalLabel[x] ?? x).join(", ") || "nenhum"}
      {info.limite_valor_centavos != null && <> · limite do agente no segmento {brl(info.limite_valor_centavos)}</>}
      {info.limite_diario != null && (
        <>
          {" "}
          · limite diário {info.uso_diario ?? "?"}/{info.limite_diario}
        </>
      )}
    </p>
  );

  if (!c.decided_by_agent) {
    return (
      <div className="agent-seal denied">
        <h4>O agente propôs o MED e a política negou: o caso fica com o analista</h4>
        <ul>
          {(c.agent_med_reasons ?? []).map((m) => (
            <li key={m}>{m}</li>
          ))}
        </ul>
        {resumo}
      </div>
    );
  }

  const pol = (detail.actions as Record<string, PolicyDecision>).contest_agent_med;
  const contest = async () => {
    setBusy(true);
    setDeny([]);
    try {
      await api.contest(c.case_id, just);
      setJust("");
      onDone();
    } catch (e) {
      if (e instanceof ApiError && e.status === 403) setDeny(e.deny);
      else onError(String(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="agent-seal">
      <h4>
        Executado pelo agente <span className="tag agent">MED {c.med_protocol ?? ""}</span>
      </h4>
      <p>
        O agente autônomo investigou, a política <code>med.autonomia</code> permitiu (revisão{" "}
        <code>{c.policy_revision ?? "–"}</code>) e o MED foi pedido sem ação humana. Decidido em {dt(c.decided_at)}.
      </p>
      {resumo}
      {c.agent_contested_by ? (
        <p>
          <b className="warn">Contestado</b> por {c.agent_contested_by} em {dt(c.agent_contested_at)}: {c.agent_contest_reason}
        </p>
      ) : (
        <div className="toolbar">
          <input
            value={just}
            onChange={(e) => setJust(e.target.value)}
            placeholder="Por que o MED do agente está errado (vai para a auditoria e para as métricas)"
            style={{ flex: 1 }}
          />
          <button className="danger" disabled={busy} onClick={contest} title={pol?.allow ? "" : (pol?.deny ?? []).join("; ")}>
            {busy ? "Enviando…" : "Contestar o MED do agente"}
          </button>
        </div>
      )}
      {deny.length > 0 && (
        <ul className="deny">
          {deny.map((m) => (
            <li key={m}>{m}</li>
          ))}
        </ul>
      )}
    </div>
  );
}

function Shap({ reasons }: { reasons: { feature: string; value?: unknown; contribution: number }[] }) {
  if (reasons.length === 0) return <p className="muted">Sem explicação (decisão sem score do modelo).</p>;
  const max = Math.max(...reasons.map((r) => Math.abs(r.contribution)), 0.0001);
  return (
    <table className="dense shap">
      <tbody>
        {reasons.map((r) => (
          <tr key={r.feature}>
            <td>
              <code>{r.feature}</code>
            </td>
            <td className="num muted">{formatValue(r.value)}</td>
            <td className="bar-cell">
              <div
                className={"bar " + (r.contribution >= 0 ? "up" : "down")}
                style={{ width: `${(Math.abs(r.contribution) / max) * 100}%` }}
              />
            </td>
            <td className="num">
              {r.contribution >= 0 ? "+" : ""}
              {r.contribution.toFixed(3)}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function formatValue(v: unknown) {
  if (typeof v === "number") return Number.isInteger(v) ? String(v) : v.toFixed(2);
  if (v === null || v === undefined) return "–";
  return String(v);
}

// ---------------------------------------------------------------- painel de ações

type ActionKey = "assign" | "escalate" | "decide_legit" | "decide_fraud" | "request_med" | "reassign_other";

const actionInfo: Record<ActionKey, { label: string; needsJust: boolean; danger?: boolean }> = {
  assign: { label: "Assumir o caso", needsJust: false },
  escalate: { label: "Escalar ao supervisor", needsJust: true },
  decide_legit: { label: "Decidir: legítima", needsJust: false },
  decide_fraud: { label: "Confirmar fraude (sem MED)", needsJust: true, danger: true },
  request_med: { label: "Confirmar fraude e pedir MED", needsJust: true, danger: true },
  reassign_other: { label: "Reatribuir", needsJust: true },
};

function Acoes({ detail, me, onDone, onError, onMe }: { detail: CaseDetail; me: Me; onDone: () => void; onError: (e: string) => void; onMe: () => void }) {
  const [just, setJust] = useState("");
  const [typology, setTypology] = useState<Typology | "">("");
  const [assignee, setAssignee] = useState("");
  const [busy, setBusy] = useState<ActionKey | null>(null);
  const [result, setResult] = useState<{ ok: boolean; text: string; deny?: string[] } | null>(null);
  const c = detail.case;
  const actions = detail.actions as Record<string, PolicyDecision>;

  useEffect(() => {
    const t = setInterval(onMe, 15000);
    return () => clearInterval(t);
  }, [onMe]);

  const run = async (k: ActionKey) => {
    setBusy(k);
    setResult(null);
    const ty = typology || null;
    try {
      switch (k) {
        case "assign":
          await api.assign(c.case_id);
          setResult({ ok: true, text: "Caso atribuído a você." });
          break;
        case "reassign_other":
          await api.assign(c.case_id, { assignee, justification: just });
          setResult({ ok: true, text: `Caso reatribuído a ${assignee}.` });
          break;
        case "escalate":
          await api.escalate(c.case_id, just);
          setResult({ ok: true, text: "Caso escalado ao supervisor." });
          break;
        case "decide_legit":
          await api.decide(c.case_id, "legitimate", just || "transação reconhecida como legítima", null);
          setResult({ ok: true, text: "Caso decidido como legítimo." });
          break;
        case "decide_fraud":
          await api.decide(c.case_id, "fraud", just, ty);
          setResult({ ok: true, text: "Fraude confirmada sem MED." });
          break;
        case "request_med": {
          const r = await api.med(c.case_id, just, ty);
          setResult({ ok: true, text: `MED executado. Protocolo ${r.med.protocol}.` });
          break;
        }
      }
      setJust("");
    } catch (e) {
      if (e instanceof ApiError && e.status === 403) {
        setResult({ ok: false, text: `Negado pela política (revisão ${e.revision ?? "?"}). O motivo ficou registrado no caso e na auditoria.`, deny: e.deny });
      } else {
        onError(String(e));
      }
    } finally {
      setBusy(null);
      onDone();
    }
  };

  const mfaAge = me.mfa_age_s;
  const medDeny = actions.request_med?.deny ?? [];
  const needsMFA = medDeny.some((m) => m.startsWith("MFA recente"));
  const keys: ActionKey[] = ["assign", "decide_legit", "escalate", "decide_fraud", "request_med", "reassign_other"];

  return (
    <section className="card actions-panel">
      <h3>Ações</h3>
      <div className="form">
        <label className="wide">
          Justificativa
          <textarea value={just} onChange={(e) => setJust(e.target.value)} rows={3} placeholder="O que você viu e por que decidiu assim" />
        </label>
        <label>
          Tipologia (fraude)
          <select value={typology} onChange={(e) => setTypology(e.target.value as Typology | "")}>
            <option value="">não informada</option>
            {Object.entries(typologyLabel).map(([k, v]) => (
              <option key={k} value={k}>
                {v}
              </option>
            ))}
          </select>
        </label>
        <label>
          Reatribuir para (supervisor)
          <input value={assignee} onChange={(e) => setAssignee(e.target.value)} placeholder="usuário, ex.: bruno.n2" />
        </label>
      </div>
      <div className="mfa">
        Segundo fator:{" "}
        {mfaAge == null ? (
          <span className="muted">sem registro</span>
        ) : (
          <span className={needsMFA ? "warn" : ""}>
            confirmado há {mfaAge < 60 ? `${mfaAge} s` : `${Math.floor(mfaAge / 60)} min`}
          </span>
        )}
        {needsMFA && (
          <a className="button" href={stepUpURL()}>
            Confirmar com o segundo fator
          </a>
        )}
      </div>
      <div className="action-buttons">
        {keys.map((k) => {
          const pol = actions[k];
          const info = actionInfo[k];
          const allowed = pol?.allow ?? false;
          return (
            <div key={k} className={"action " + (allowed ? "allowed" : "denied")}>
              <button
                className={info.danger && allowed ? "danger-solid" : ""}
                disabled={busy !== null || (k === "reassign_other" && !assignee)}
                onClick={() => run(k)}
                title={allowed ? "A política permite" : "A política deve negar; tentar registra a negação"}
              >
                {busy === k ? "Enviando…" : info.label}
              </button>
              {!allowed && pol && pol.deny.length > 0 && (
                <ul className="deny">
                  {pol.deny.map((m) => (
                    <li key={m}>{m}</li>
                  ))}
                </ul>
              )}
            </div>
          );
        })}
      </div>
      {result && (
        <div className={result.ok ? "result ok" : "result denied"}>
          {result.text}
          {result.deny && (
            <ul>
              {result.deny.map((m) => (
                <li key={m}>{m}</li>
              ))}
            </ul>
          )}
        </div>
      )}
      <p className="muted small">
        Política {detail.policy_revision}. Botões em cinza: a política negaria agora (o motivo aparece embaixo). Você ainda pode tentar,
        e a negação fica registrada.
      </p>
      <h4>Histórico do caso</h4>
      <table className="dense">
        <tbody>
          {detail.events.map((e) => (
            <tr key={e.id}>
              <td>{dt(e.created_at)}</td>
              <td>
                <b>{e.action}</b>
              </td>
              <td>{e.actor}</td>
              <td className="muted">{summarizeDetail(e.detail)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}

function summarizeDetail(d?: Record<string, unknown>) {
  if (!d) return "";
  const parts: string[] = [];
  for (const k of ["requested_action", "outcome", "typology", "assignee", "protocol", "justification"]) {
    if (d[k]) parts.push(`${k}: ${String(d[k])}`);
  }
  const deny = (d.policy as { deny?: string[] } | undefined)?.deny ?? (d.deny as string[] | undefined);
  if (deny?.length) parts.push(`negado: ${deny.join("; ")}`);
  return parts.join(" · ");
}

// ---------------------------------------------------------------- trilha de auditoria

function Auditoria({ id, detail, onError }: { id: string; detail: CaseDetail; onError: (e: string) => void }) {
  const [records, setRecords] = useState<AuditRecord[] | null>(null);
  const [open, setOpen] = useState<number | null>(null);

  useEffect(() => {
    api
      .audit(id)
      .then((r) => setRecords(r.records))
      .catch((e) => onError(String(e)));
  }, [id, onError]);

  const c = detail.case;
  return (
    <div className="card">
      <h3>Reconstrução da decisão</h3>
      <dl className="wide-dl">
        <dt>Transação</dt>
        <dd>
          <code>{c.transfer_id}</code> · {brl(c.amount_cents)} · {segmentLabel[c.segment]}
        </dd>
        <dt>Motor antifraude</dt>
        <dd>
          {decisionLabel[c.decision]} · score {c.score?.toFixed(3) ?? "–"} · modelo {c.model_version ?? "–"} · faixas{" "}
          {c.fraud_policy_version ?? "–"}
        </dd>
        <dt>Decisão do caso</dt>
        <dd>
          {c.outcome ? `${c.outcome === "fraud" ? "fraude" : "legítima"} por ${c.decided_by} em ${dt(c.decided_at)}` : "pendente"}
          {c.typology && ` · ${typologyLabel[c.typology as Typology]}`}
        </dd>
        <dt>Política</dt>
        <dd>
          <code>{c.policy_revision ?? "–"}</code>
        </dd>
        <dt>MED</dt>
        <dd>{c.med_protocol ? `${c.med_status} · protocolo ${c.med_protocol}` : (c.med_status ?? "–")}</dd>
        <dt>Justificativa</dt>
        <dd>{c.justification ?? "–"}</dd>
      </dl>
      <h3>Registros na auditoria central</h3>
      {records === null ? (
        <p className="muted">Carregando…</p>
      ) : records.length === 0 ? (
        <p className="muted">Nenhum registro ainda (a auditoria consome do Kafka em segundos).</p>
      ) : (
        <table className="dense">
          <thead>
            <tr>
              <th className="num">#</th>
              <th>Registrado</th>
              <th>Evento</th>
              <th>Produtor</th>
              <th>Ator</th>
              <th>Versões</th>
              <th>Resumo</th>
              <th>Hash</th>
            </tr>
          </thead>
          <tbody>
            {records.map((r) => (
              <Fragment key={r.seq}>
                <tr className="clickable" onClick={() => setOpen(open === r.seq ? null : (r.seq ?? null))}>
                  <td className="num">{r.seq}</td>
                  <td>{dt(r.recorded_at)}</td>
                  <td>
                    <code>{r.event_type}</code>
                  </td>
                  <td>{r.producer}</td>
                  <td>
                    {r.actor_type ?? ""} {r.actor_id ?? ""}
                  </td>
                  <td className="muted small">
                    {r.model_version && <div>modelo {r.model_version}</div>}
                    {r.policy_version && <div>política {r.policy_version}</div>}
                  </td>
                  <td className="muted">{summarizeRecord(r)}</td>
                  <td>
                    <code title={r.hash}>{r.hash?.slice(0, 10)}</code>
                  </td>
                </tr>
                {open === r.seq && (
                  <tr>
                    <td colSpan={8}>
                      <pre>{JSON.stringify(r.payload, null, 2)}</pre>
                    </td>
                  </tr>
                )}
              </Fragment>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

function summarizeRecord(r: AuditRecord) {
  const data = ((r.payload as { data?: Record<string, unknown> } | undefined)?.data ?? {}) as Record<string, unknown>;
  const parts: string[] = [];
  for (const k of ["decision", "status", "final_status", "action", "outcome", "protocol", "med_protocol"]) {
    if (data[k] != null) parts.push(`${k}: ${String(data[k])}`);
  }
  if (typeof data.score === "number") parts.push(`score: ${data.score.toFixed(3)}`);
  const deny = (data.policy as { deny?: string[] } | undefined)?.deny;
  if (deny?.length) parts.push(`negado: ${deny.join("; ")}`);
  return parts.join(" · ");
}
