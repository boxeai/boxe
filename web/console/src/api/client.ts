// The one way the page talks to `boxectl console`: same-origin /api calls,
// JSON bodies, the X-Boxe-Console header on every write, and errors as
// {error:{message,reason,field?}} turned into ApiError.

import type {
  CheckResult, Credentials, DecisionEvent, EgressPolicy, Explanation, Health, IngressPolicy, Overview,
  PolicyItem, RenderResult, SandboxList, SandboxSummary, Session, TemplateItem, TemplateSpec, WarmPool,
} from "./types";

export class ApiError extends Error {
  status: number;
  reason: string;
  field?: string;
  constructor(status: number, message: string, reason: string, field?: string) {
    super(message);
    this.status = status;
    this.reason = reason;
    this.field = field;
  }
}

type Query = Record<string, string | number | boolean | undefined | null>;

export function qs(q: Query): string {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(q)) {
    if (v === undefined || v === null || v === "" || v === false) continue;
    p.set(k, v === true ? "1" : String(v));
  }
  const s = p.toString();
  return s ? "?" + s : "";
}

async function call<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (method !== "GET" && method !== "HEAD") headers["X-Boxe-Console"] = "1";
  if (body !== undefined) headers["Content-Type"] = "application/json";
  let res: Response;
  try {
    res = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), credentials: "same-origin" });
  } catch {
    throw new ApiError(0, "The console server didn't answer. Is boxectl console still running?", "ConsoleError");
  }
  if (res.status === 204) return undefined as T;
  const text = await res.text();
  let data: unknown = undefined;
  if (text) {
    try { data = JSON.parse(text); } catch { data = undefined; }
  }
  if (!res.ok) {
    const e = (data as { error?: { message?: string; reason?: string; field?: string } } | undefined)?.error;
    const fallback = res.status === 401
      ? "Your console session has ended. Open the address boxectl console printed."
      : `The console server answered ${res.status}.`;
    throw new ApiError(res.status, e?.message || fallback, e?.reason || "ConsoleError", e?.field);
  }
  return data as T;
}

const enc = encodeURIComponent;
const ref = (ns: string, name: string) => `${enc(ns)}/${enc(name)}`;

export type SandboxQuery = {
  namespace?: string; q?: string; state?: string; template?: string; owner?: "me" | "all";
  blocked?: boolean; sort?: string; page?: number; size?: number;
};

export const api = {
  session: () => call<Session>("GET", "/api/session"),
  health: () => call<Health>("GET", "/api/health"),
  overview: (namespace: string) => call<Overview>("GET", "/api/overview" + qs({ namespace })),

  sandboxes: (q: SandboxQuery) => call<SandboxList>("GET", "/api/sandboxes" + qs(q)),
  sandbox: (ns: string, name: string) => call<SandboxSummary>("GET", `/api/sandboxes/${ref(ns, name)}`),
  createSandbox: (namespace: string, name: string, template: string) =>
    call<SandboxSummary>("POST", "/api/sandboxes", { namespace, name, template }),
  deleteSandbox: (ns: string, name: string) => call<void>("DELETE", `/api/sandboxes/${ref(ns, name)}`),
  warmPools: (namespace: string) => call<WarmPool[]>("GET", "/api/warmpools" + qs({ namespace })),

  recentEvents: (q: { namespace?: string; sandbox?: string; limit?: number }) =>
    call<{ items: DecisionEvent[] }>("GET", "/api/events/recent" + qs(q)),
  streamURL: (q: { namespace?: string; sandbox?: string }) => "/api/events/stream" + qs(q),

  explain: (body: { namespace: string; labels: Record<string, string>; request: string; asEnforce?: boolean; draft?: EgressPolicy }) =>
    call<Explanation>("POST", "/api/explain", body),

  egressPolicies: (namespace: string) => call<PolicyItem<EgressPolicy>[]>("GET", "/api/egresspolicies" + qs({ namespace })),
  egressPoliciesSelecting: (namespace: string, labels: Record<string, string>) =>
    call<PolicyItem<EgressPolicy>[]>("GET", "/api/egresspolicies" + qs({ namespace, labels: Object.entries(labels).map(([k, v]) => k + "=" + v).join(",") })),
  egressPolicy: (ns: string, name: string) => call<PolicyItem<EgressPolicy>>("GET", `/api/egresspolicies/${ref(ns, name)}`),
  checkEgress: (object: EgressPolicy, original?: { namespace: string; name: string }) =>
    call<CheckResult>("POST", "/api/egresspolicies/check", { object, original }),
  createEgress: (object: EgressPolicy) => call<PolicyItem<EgressPolicy>>("POST", "/api/egresspolicies", { object }),
  updateEgress: (object: EgressPolicy) =>
    call<PolicyItem<EgressPolicy>>("PUT", `/api/egresspolicies/${ref(object.metadata.namespace, object.metadata.name)}`, { object }),
  deleteEgress: (ns: string, name: string) => call<void>("DELETE", `/api/egresspolicies/${ref(ns, name)}`),

  ingressPolicies: (namespace: string) => call<PolicyItem<IngressPolicy>[]>("GET", "/api/ingresspolicies" + qs({ namespace })),
  ingressPolicy: (ns: string, name: string) => call<PolicyItem<IngressPolicy>>("GET", `/api/ingresspolicies/${ref(ns, name)}`),
  checkIngress: (object: IngressPolicy, original?: { namespace: string; name: string }) =>
    call<CheckResult>("POST", "/api/ingresspolicies/check", { object, original }),
  createIngress: (object: IngressPolicy) => call<PolicyItem<IngressPolicy>>("POST", "/api/ingresspolicies", { object }),
  updateIngress: (object: IngressPolicy) =>
    call<PolicyItem<IngressPolicy>>("PUT", `/api/ingresspolicies/${ref(object.metadata.namespace, object.metadata.name)}`, { object }),
  deleteIngress: (ns: string, name: string) => call<void>("DELETE", `/api/ingresspolicies/${ref(ns, name)}`),

  templates: (namespace: string) => call<TemplateItem[]>("GET", "/api/templates" + qs({ namespace })),
  renderTemplate: (spec: TemplateSpec) => call<RenderResult>("POST", "/api/templates/render", { spec }),
  createTemplate: (spec: TemplateSpec) => call<TemplateItem>("POST", "/api/templates", { spec }),
  updateTemplate: (spec: TemplateSpec) => call<TemplateItem>("PUT", `/api/templates/${ref(spec.namespace, spec.name)}`, { spec }),
  deleteTemplate: (ns: string, name: string) => call<void>("DELETE", `/api/templates/${ref(ns, name)}`),

  credentials: (namespace: string) => call<Credentials>("GET", "/api/credentials" + qs({ namespace })),
};

export function errorText(e: unknown): string {
  if (e instanceof ApiError) return e.message;
  if (e instanceof Error) return e.message;
  return String(e);
}
