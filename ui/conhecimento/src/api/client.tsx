// Cliente da plataforma de conhecimento, sempre pelo BFF (/api/*): o navegador nunca vê o token
// (sessão em cookie httpOnly). O tenant vem do token, no servidor. Tipos gerados do OpenAPI (pnpm gen).
import type { components } from "./schema";

type S = components["schemas"];
export type Version = S["Version"];
export type VersionStatus = S["VersionStatus"];
export type Alert = S["Alert"];
export type VersionDetail = S["VersionDetail"];
export type DocumentItem = S["DocumentItem"];
export type Collection = S["Collection"];
export type Classification = S["Classification"];
export type SearchResponse = S["SearchResponse"];
export type SearchResult = S["SearchResult"];
export type Usage = S["Usage"];
export type WhoAmI = S["WhoAmI"];
export type DocumentFull = {
  document_id: string;
  title: string;
  collection: string;
  owner: string;
  tags: string[];
  created_by: string;
  created_at: string;
  published_version: string | null;
  versions: Version[];
};
export type Collections = {
  collections: Collection[];
  classifications: Classification[];
  min_relevance: Record<string, number>;
  default_min_relevance: number;
  max_file_bytes: number;
};
export type Tenant = { tenant_id: string; name: string; created_by: string; created_at: string };
export type Me = { username: string; name: string; roles: string[]; allowed: boolean; required_role: string };

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

async function call<T>(method: string, path: string, body?: unknown): Promise<T> {
  const isForm = body instanceof FormData;
  const headers: Record<string, string> = { "X-CSRF": "1" };
  if (body !== undefined && !isForm) headers["Content-Type"] = "application/json";
  const res = await fetch(path, {
    method,
    credentials: "same-origin",
    headers,
    body: body === undefined ? undefined : isForm ? body : JSON.stringify(body),
  });
  if (res.status === 204) return undefined as T;
  const text = await res.text();
  let data: any;
  try {
    data = text ? JSON.parse(text) : undefined;
  } catch {
    data = { message: text };
  }
  if (!res.ok) throw new ApiError(res.status, data?.message ?? data?.error ?? res.statusText);
  return data as T;
}

export const api = {
  me: () => call<Me>("GET", "/auth/me"),
  logout: () => call<{ logout_url: string }>("POST", "/auth/logout"),
  whoami: () => call<WhoAmI>("GET", "/api/whoami"),
  collections: () => call<Collections>("GET", "/api/collections"),
  upload: (form: FormData) => call<Version>("POST", "/api/documents", form),
  documents: (collection = "", q = "") => {
    const p = new URLSearchParams();
    if (collection) p.set("collection", collection);
    if (q) p.set("q", q);
    return call<{ documents: DocumentItem[] }>("GET", `/api/documents?${p}`);
  },
  document: (id: string) => call<DocumentFull>("GET", `/api/documents/${id}`),
  versions: (status: string[], mine = false) => {
    const p = new URLSearchParams();
    if (status.length) p.set("status", status.join(","));
    if (mine) p.set("mine", "true");
    return call<{ versions: Version[] }>("GET", `/api/versions?${p}`);
  },
  version: (id: string) => call<VersionDetail>("GET", `/api/versions/${id}`),
  resolve: (id: string, alert: number, note: string) =>
    call<Version>("POST", `/api/versions/${id}/alerts/${alert}/resolve`, { note }),
  approve: (id: string, note: string) => call<Version>("POST", `/api/versions/${id}/approve`, { note }),
  reject: (id: string, reason: string) => call<Version>("POST", `/api/versions/${id}/reject`, { reason }),
  retire: (id: string, reason: string) => call<Version>("POST", `/api/versions/${id}/retire`, { reason }),
  retry: (id: string) => call<Version>("POST", `/api/versions/${id}/retry`),
  rollback: (doc: string, version_id: string, reason: string) =>
    call<Version>("POST", `/api/documents/${doc}/rollback`, { version_id, reason }),
  search: (query: string, collections: string[], k: number) =>
    call<SearchResponse>("POST", "/api/search", { query, collections, k }),
  usage: (days: number) => call<Usage>("GET", `/api/usage?days=${days}`),
  tenants: () => call<{ tenants: Tenant[] }>("GET", "/api/tenants"),
  createTenant: (tenant_id: string, name: string) => call<Tenant>("POST", "/api/tenants", { tenant_id, name }),
};

export const dt = (s?: string | null) => (s ? new Date(s).toLocaleString("pt-BR") : "–");
export const day = (s?: string | null) => (s ? new Date(s).toLocaleDateString("pt-BR") : "sem prazo");

export const statusLabel: Record<VersionStatus, string> = {
  received: "Recebido",
  processing: "Processando",
  rejected_auto: "Rejeitado na varredura",
  pending_review: "Aguardando curador",
  awaiting_second_approval: "Aguardando 2º curador",
  approved: "Aprovado (publicando)",
  published: "Publicado",
  publish_failed: "Falha na publicação",
  rejected: "Rejeitado pelo curador",
  superseded: "Substituído",
  archived: "Arquivado (rollback)",
  retired: "Vigência encerrada",
};

export const classLabel: Record<string, string> = {
  publico: "Público",
  interno: "Interno",
  confidencial: "Confidencial",
  restrito: "Restrito",
};

export const kindLabel: Record<string, string> = {
  pii: "Dado pessoal (PII)",
  prompt_injection: "Prompt injection",
  hidden_text: "Texto oculto",
  extraction: "Extração",
};

export const stepLabel: Record<string, string> = {
  received: "recebido na quarentena",
  processing: "processamento iniciado",
  type_check: "tipo real conferido",
  extracted: "texto extraído",
  scanned: "varredura (PII, injection, texto oculto)",
  chunked: "dividido em chunks",
  pending_review: "aguardando curador",
  alert_resolved: "alerta resolvido",
  first_approval: "1ª aprovação",
  approved: "aprovado",
  published: "publicado",
  publish_failed: "falha na publicação",
  publish_retry: "publicação repetida",
  rejected: "rejeitado",
  rejected_auto: "rejeitado automaticamente",
  superseded: "substituído por versão nova",
  archived: "arquivado (rollback)",
  rolled_back: "voltou a valer (rollback)",
  retired: "vigência encerrada",
};

export const transient: VersionStatus[] = ["received", "processing", "approved"];

export function StatusPill({ v }: { v: Pick<Version, "status" | "in_force" | "valid_until"> }) {
  const expired = v.status === "published" && !v.in_force;
  return (
    <span className={`status-pill st-${v.status}`}>
      {statusLabel[v.status]}
      {expired && " · fora da vigência"}
    </span>
  );
}
