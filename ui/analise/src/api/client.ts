// Cliente das APIs da análise, sempre pelo BFF (/api/*). O navegador nunca vê o token:
// a sessão é um cookie httpOnly. /api/cases vai para a API de casos e /api/policy para o
// serviço de políticas (UPSTREAM_ROUTES do BFF). Os tipos vêm do OpenAPI (pnpm gen).
import type { components } from "./schema";
import type { components as pol } from "./politicas";

type S = components["schemas"];
export type Case = S["Case"];
export type CaseListItem = Case & { destination_masked?: string | null };
export type Typology = NonNullable<S["Typology"]>;
export type Reason = { feature: string; value?: unknown; contribution: number };
export type Transfer = Omit<S["Transfer"], "reasons"> & { reasons?: Reason[] | null };
export type CaseDetail = Omit<Required<S["CaseDetail"]>, "transfer"> & { transfer: Transfer | null };
export type Graph = S["Graph"];
export type PolicyDecision = S["PolicyDecision"];
export type AuditRecord = S["AuditRecord"];
export type CaseEvent = S["CaseEvent"];
export type MEDRequest = S["MEDRequest"];
export type ConfigVersion = pol["schemas"]["ConfigVersion"];
export type PolicyView = {
  bundle: string;
  package: string;
  revision: string;
  active: ConfigVersion;
  versions: ConfigVersion[];
  rego: Record<string, string>;
  switches?: string[];
};
export type Bundle = "analista" | "autonomia" | "mcp";
// Agente assistido (fase 5): saídas anexadas ao caso e chamadas à API do agente (/api/agent).
export type AgentFinding = { texto: string; citacoes: string[] };
export type Dossier = {
  resumo: string;
  recomendacao: "provavel_fraude" | "provavel_legitimo" | "inconclusivo";
  confianca: number;
  tipologia_provavel: string;
  achados: AgentFinding[];
  politicas: AgentFinding[];
  lacunas: string[];
  proximos_passos: string[];
  erro?: string;
};
export type ChatAnswer = { resposta: string; citacoes: string[]; recusou: boolean; erro?: string };
export type AgentToolCall = {
  server: string;
  tool: string;
  latency_ms: number;
  ok: boolean;
  denied: boolean;
  refs: string[];
  result_bytes: number;
  truncated?: boolean;
  error?: string | null;
};
export type AgentOutput = Omit<S["AgentOutput"], "content" | "tool_calls"> & {
  content: Dossier | ChatAnswer;
  tool_calls: AgentToolCall[];
};
export type AgentOutputs = { outputs: AgentOutput[]; legend: Record<string, string> };
export type AgentRun = {
  status: string;
  model: string;
  trace_id: string;
  langfuse_url?: string | null;
  duration_ms: number;
  citations: { total: number; invalid: number; removed_findings: string[] };
  output?: { output_id: string } | null;
  attach_error?: string;
};
export type View = "queue" | "mine" | "unassigned" | "escalated" | "decided" | "agent" | "all";
// Fase 6: agente autônomo (métricas da API de casos, estado do worker e uso do limite diário).
export type AgentMetrics = S["AgentMetrics"];
export type AutonomyInfo = {
  confianca_composta?: number;
  confianca_agente?: number;
  evidencia?: number;
  sinais?: string[];
  limite_valor_centavos?: number | null;
  limite_diario?: number | null;
  uso_diario?: number | null;
};
export type WorkerStatus = {
  configured: boolean;
  running: boolean;
  enabled: boolean;
  deny?: string[];
  policy_revision?: string | null;
  agent_version?: string;
  quota?: { per_hour: number; remaining: number };
  received?: number;
  investigated?: number;
  proposed?: number;
  med_executed?: number;
  med_denied?: number;
  failed?: number;
  dlq?: number;
  skipped?: Record<string, number>;
  last_event_at?: string | null;
  last_error?: string | null;
  last_cases?: {
    case_id: string;
    case_number?: string;
    at: string;
    outcome: string;
    reason?: string;
    recommendation?: string;
    confidence?: number;
    med?: { status: string; motivos?: string[]; protocolo?: string | null; reason?: string } | null;
  }[];
};
export type MEDUsage = {
  date: string;
  used: number;
  limit: number | null;
  enabled: boolean;
  policy_revision: string;
  error?: string;
  last_24h: { executed: number; denied: number };
};
export type CaseList = { items: CaseListItem[]; counts: Record<string, number>; limit: number; offset: number };
export type Me = {
  username: string;
  name: string;
  roles: string[];
  allowed: boolean;
  required_role: string;
  auth_time: number;
  mfa_age_s: number | null;
};

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
    public deny: string[] = [],
    public revision?: string,
  ) {
    super(message);
  }
}

async function call<T>(method: string, path: string, body?: unknown): Promise<T> {
  const res = await fetch(path, {
    method,
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", "X-CSRF": "1" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (res.status === 204) return undefined as T;
  const text = await res.text();
  let data: any;
  try {
    data = text ? JSON.parse(text) : undefined;
  } catch {
    data = { message: text };
  }
  if (!res.ok) {
    const msg = data?.deny?.length ? data.deny.join("; ") : (data?.message ?? data?.error ?? res.statusText);
    throw new ApiError(res.status, msg, data?.deny ?? [], data?.policy_revision);
  }
  return data as T;
}

export const api = {
  me: () => call<Me>("GET", "/auth/me"),
  logout: () => call<{ logout_url: string }>("POST", "/auth/logout"),
  cases: (view: View, segment = "", decision = "") => {
    const q = new URLSearchParams({ view, limit: "100" });
    if (segment) q.set("segment", segment);
    if (decision) q.set("decision", decision);
    return call<CaseList>("GET", `/api/cases?${q}`);
  },
  detail: (id: string) => call<CaseDetail>("GET", `/api/cases/${id}`),
  audit: (id: string) => call<{ records: AuditRecord[]; count: number }>("GET", `/api/cases/${id}/audit`),
  assign: (id: string, body?: { assignee: string; justification: string }) =>
    call<Case>("POST", `/api/cases/${id}/assign`, body ?? {}),
  escalate: (id: string, justification: string) => call<Case>("POST", `/api/cases/${id}/escalate`, { justification }),
  decide: (id: string, outcome: "fraud" | "legitimate", justification: string, typology: Typology | null) =>
    call<Case>("POST", `/api/cases/${id}/decision`, { outcome, justification, typology }),
  med: (id: string, justification: string, typology: Typology | null) =>
    call<{ case: Case; med: MEDRequest }>("POST", `/api/cases/${id}/med`, { justification, typology }),
  agentOutputs: (id: string) => call<AgentOutputs>("GET", `/api/cases/${id}/agent`),
  agentDossier: (id: string) => call<AgentRun>("POST", `/api/agent/cases/${id}/dossier`),
  agentChat: (id: string, pergunta: string, historico: { pergunta: string; resposta: string }[]) =>
    call<AgentRun>("POST", `/api/agent/cases/${id}/chat`, { pergunta, historico }),
  policy: (bundle = "analista") => call<PolicyView>("GET", `/api/policy/${bundle}`),
  propose: (config: unknown, justification: string, bundle = "analista") =>
    call<ConfigVersion>("POST", `/api/policy/${bundle}/proposals`, { config, justification }),
  approve: (id: number, note: string) =>
    call<{ version: ConfigVersion; revision: string }>("POST", `/api/policy/proposals/${id}/approve`, { note }),
  reject: (id: number, note: string) =>
    call<{ version: ConfigVersion; revision: string }>("POST", `/api/policy/proposals/${id}/reject`, { note }),
  // fase 6
  killSwitch: (bundle: Bundle, sw: string, justification: string) =>
    call<{ version: ConfigVersion; revision: string; switch: string }>("POST", `/api/policy/${bundle}/kill-switch`, {
      switch: sw,
      justification,
    }),
  contest: (id: string, justification: string) => call<Case>("POST", `/api/cases/${id}/contest`, { justification }),
  agentMetrics: (hours = 24) => call<AgentMetrics>("GET", `/api/agent-metrics?hours=${hours}`),
  workerStatus: () => call<WorkerStatus>("GET", `/api/agent/worker`),
  medUsage: () => call<MEDUsage>("GET", `/api/med/agent-usage`),
};

// stepUpURL volta para a mesma tela depois do novo login com MFA.
export const stepUpURL = () =>
  "/auth/step-up?return=" + encodeURIComponent(window.location.pathname + window.location.search + window.location.hash);

export const brl = (cents: number) =>
  (cents / 100).toLocaleString("pt-BR", { style: "currency", currency: "BRL" });

export const dt = (s?: string | null) => (s ? new Date(s).toLocaleString("pt-BR") : "–");

export const decisionLabel: Record<string, string> = {
  APPROVED: "Aprovada",
  APPROVED_FLAGGED: "Aprovada e marcada",
  STEP_UP: "Step-up",
  BLOCKED: "Bloqueada",
  NOT_EVALUATED: "Não avaliada",
};

export const statusLabel: Record<string, string> = {
  open: "Aberto",
  assigned: "Em análise",
  escalated: "Escalado",
  decided: "Decidido",
};

export const segmentLabel: Record<string, string> = { varejo: "Varejo", alta_renda: "Alta renda", pj: "PJ" };

export const typologyLabel: Record<Typology, string> = {
  conta_laranja: "Conta laranja",
  falsa_central: "Falsa central",
  account_takeover: "Account takeover",
  falso_parente: "Falso parente",
  outra: "Outra",
};

export const switchLabel: Record<string, string> = {
  med_analista: "MED pelo analista",
  med_automatico: "MED automático do agente",
  worker: "Worker autônomo (investigação por evento)",
  ferramentas: "Todas as ferramentas MCP do agente",
};

export const roleLabel: Record<string, string> = {
  analista_n1: "Analista N1",
  analista_n2: "Analista N2",
  supervisor: "Supervisor",
  gestor_risco: "Gestor de risco",
  auditor: "Auditor",
};
