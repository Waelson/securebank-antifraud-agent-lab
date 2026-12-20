// Cliente da API do simulador, sempre pelo BFF (/api/*). O navegador nunca vê o token:
// a sessão é um cookie httpOnly. Os tipos vêm do OpenAPI (pnpm gen).
import type { components } from "./schema";

type S = components["schemas"];
export type Scenario = Required<S["Scenario"]>;
export type Run = Required<S["Run"]> & { request: RunRequest; error?: string | null; created_by_name?: string | null };
export type RunRequest = S["RunRequest"];
export type LogLine = Omit<Required<S["LogLine"]>, "reasons"> & { reasons: Reason[] };
export type Latency = S["Latency"];
export type Reason = { feature: string; value?: unknown; contribution: number };
export type ScenarioScore = {
  scenario_id: string;
  label: string;
  count: number;
  detected: number;
  false_positives: number;
  not_evaluated: number;
  by_decision: Record<string, number>;
  latency: Latency;
};
export type Scoreboard = {
  run_id: string;
  totals: Record<string, number>;
  matrix: { label: string; decision: string; count: number }[];
  detection_rate: number | null;
  false_positive_rate: number | null;
  latency: Latency;
  fraud_latency: Latency;
  scenarios: ScenarioScore[];
};
export type SimAccount = { account_id: string; customer_id: string; display_name: string; segment: string; role: string; avg_amount_cents: number };
export type PopulationView = {
  accounts: SimAccount[];
  mules: { pix_key: string; holder_name: string; key_created_at: string }[];
  totals: Record<string, number>;
};
export type Me = { username: string; name: string; roles: string[]; allowed: boolean; required_role: string };

export class ApiError extends Error {
  constructor(public status: number, message: string) {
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
  const data = text ? JSON.parse(text) : undefined;
  if (!res.ok) throw new ApiError(res.status, data?.message ?? data?.error ?? res.statusText);
  return data as T;
}

export const api = {
  me: () => call<Me>("GET", "/auth/me"),
  logout: () => call<{ logout_url: string }>("POST", "/auth/logout"),
  scenarios: () => call<Scenario[]>("GET", "/api/scenarios"),
  accounts: (q = "") => call<PopulationView>("GET", "/api/accounts" + q),
  generate: (body: { customers: number; mules: number; victim_ratio: number; seed?: number }) =>
    call<PopulationView>("POST", "/api/accounts/generate", body),
  runs: () => call<Run[]>("GET", "/api/runs"),
  run: (id: string) => call<Run>("GET", `/api/runs/${id}`),
  start: (req: RunRequest) => call<Run>("POST", "/api/runs", req),
  stop: (id: string) => call<Run>("POST", `/api/runs/${id}/stop`),
  pause: (id: string) => call<Run>("POST", `/api/runs/${id}/pause`),
  resume: (id: string) => call<Run>("POST", `/api/runs/${id}/resume`),
  discard: (id: string) => call<void>("DELETE", `/api/runs/${id}/data`),
  lines: (id: string, limit = 200) => call<LogLine[]>("GET", `/api/runs/${id}/transfers?limit=${limit}`),
  stepUp: (id: string, transferId: string, response: "confirm" | "deny") =>
    call<LogLine>("POST", `/api/runs/${id}/transfers/${transferId}/step-up`, { response }),
  scoreboard: (id: string) => call<Scoreboard>("GET", `/api/runs/${id}/scoreboard`),
};

export const brl = (cents: number) =>
  (cents / 100).toLocaleString("pt-BR", { style: "currency", currency: "BRL" });

export const decisionLabel: Record<string, string> = {
  APPROVED: "Aprovada",
  APPROVED_FLAGGED: "Aprovada e marcada",
  STEP_UP: "Step-up",
  BLOCKED: "Bloqueada",
  NOT_EVALUATED: "Não avaliada",
  REJEITADA_NO_CORE: "Recusada no core",
  ERRO: "Erro",
};
