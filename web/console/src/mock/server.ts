// The dev mock: answers every endpoint of docs/contracts/console-api.md in
// the browser, so the UI can be built and checked without a cluster. Loaded
// only when VITE_MOCK=1 (see main.tsx); a production build never contains it.
// Its tiny decider exists only to give the mock plausible answers; the real
// console asks boxectl, which uses the gateway's own code.

import type {
  CheckResult, Credentials, DecisionEvent, Effects, EgressPolicy, Explanation, IngressPolicy, LabelSelector, Overview, PolicyItem, RenderResult,
  SandboxList, SandboxSummary, Session, TemplateItem, TemplateSpec, WarmPool,
} from "../api/types";
import { toYAML } from "../lib/format";
import { awsRoleOf, k8sSecretOf, parseURI } from "../lib/policy";
import {
  EGRESS, FOREIGN_TEMPLATE, INGRESS, INGRESS_DOMAIN, ME, MOCK_MARKER, pick, r5, REJECTED, SANDBOXES, SECRETS, GRANTS, statusOf, TEAMS, TEMPLATES, TRAFFIC, TRUST, uuid, type MockSandbox,
} from "./data";

const deny = (reason: string) => ({ allowed: false, reason });
const ok = { allowed: true };

function session(): Session {
  const can: Session["can"] = {};
  for (const t of TEAMS) can[t] = { createSandbox: ok, deleteSandbox: ok, exec: ok, writeEgressPolicy: ok, writeIngressPolicy: ok, writeTemplate: ok, readEvents: ok };
  can.platform = { ...can.platform!, writeTemplate: deny("sandboxtemplates.extensions.agents.x-k8s.io is forbidden: User \"maria.lopes\" cannot create resource \"sandboxtemplates\" in the namespace \"platform\""), writeEgressPolicy: deny("egresspolicies.boxe.samueltorres.github.io is forbidden in platform") };
  can.ci = { ...can.ci!, createSandbox: deny("sandboxclaims.extensions.agents.x-k8s.io is forbidden in ci"), deleteSandbox: deny("sandboxclaims.extensions.agents.x-k8s.io is forbidden in ci"), exec: deny("pods/exec is forbidden in ci"), writeTemplate: deny("forbidden in ci"), writeEgressPolicy: deny("forbidden in ci"), writeIngressPolicy: deny("forbidden in ci") };
  return { user: { username: ME, groups: ["research-team", "system:authenticated"] }, context: "kind-boxe", server: "https://127.0.0.1:6443", version: "v0.7.0-mock (" + MOCK_MARKER + ")",
    trustDomain: TRUST, ingressDomain: INGRESS_DOMAIN, ingressAudience: "boxe-ingress", namespaces: TEAMS, can, warnings: [] };
}

const inNs = (ns: string | null) => (x: { namespace: string } | { metadata: { namespace: string } }) => {
  const n = "namespace" in x ? x.namespace : x.metadata.namespace;
  return !ns || n === ns;
};

function selects(sel: LabelSelector | undefined, labels: Record<string, string>): boolean {
  return Object.entries(sel?.matchLabels || {}).every(([k, v]) => labels[k] === v) && (sel?.matchExpressions || []).every((e) =>
    e.operator === "In" ? (e.values || []).includes(labels[e.key] || "") : e.operator === "NotIn" ? !(e.values || []).includes(labels[e.key] || "") : e.operator === "Exists" ? e.key in labels : !(e.key in labels));
}
const labelsOf = (s: MockSandbox) => ({ "boxe.dev/profile": s.profile });
const tick = (s: MockSandbox) => { if (s.state === "Starting" && s.readyAt && Date.now() > s.readyAt) { s.state = "Running"; s.detail = undefined; } };

// ---------- a tiny decider for the mock's sample answers ----------

type Req = { conn: boolean; method: string; scheme: string; host: string; port: number; path: string; query: boolean };
function parse(line: string): Req | string {
  const m = line.trim().match(/^(\S+)\s+(\S+)$/);
  if (!m) return "give the request as <METHOD> <URL> or TLS <host>[:<port>]";
  const method = m[1]!.toUpperCase();
  if (method === "TLS") { const [h, p] = m[2]!.split(":"); return { conn: true, method, scheme: "https", host: (h || "").toLowerCase(), port: Number(p || 443), path: "", query: false }; }
  let u: URL;
  try { u = new URL(m[2]!); } catch { return "the URL does not parse: include the scheme, https:// or http://"; }
  const raw = m[2]!.replace(/^https?:\/\/[^/]+/i, "") || "/";
  const q = raw.indexOf("?");
  return { conn: false, method, scheme: u.protocol.slice(0, -1), host: u.hostname.toLowerCase(), port: Number(u.port || (u.protocol === "https:" ? 443 : 80)), path: q < 0 ? raw : raw.slice(0, q), query: q >= 0 };
}
const spec = (p: string, h: string) => p === "*" ? (h.endsWith("." + INGRESS_DOMAIN) ? 0 : 1) : p.startsWith("*.") ? (h.endsWith(p.slice(1)) && !h.slice(0, -p.length + 1).includes(".") ? 2 : 0) : p === h ? 3 : 0;
const pathMatch = (t: string, p: string) => {
  const a = t.split("/").slice(1), b = p.split("/").slice(1);
  for (let i = 0; i < a.length; i++) {
    if (a[i] === "**") return b.length > i;
    if (i >= b.length || (a[i] !== "*" && a[i] !== b[i]) || !b[i]) return false;
  }
  return a.length === b.length;
};
const nonCanonical = (p: string) => /%2f|%5c|\\/i.test(p) || /\/\/|\/\.\.?(\/|$)/.test(p);

type D = { decision: "allow" | "deny" | "audit"; reason: string; verdict: string; policy?: EgressPolicy; rule?: number; host?: string; template?: string; cred?: Effects; selected: EgressPolicy[] };
function decide(ns: string, labels: Record<string, string>, r: Req, pols: EgressPolicy[] = EGRESS, asEnforce = false): D {
  const selected = pols.filter((p) => p.metadata.namespace === ns && selects(p.spec.sandboxSelector, labels));
  const base = { selected, verdict: "Deny" };
  if (!selected.length) return { ...base, decision: "deny", reason: "NoPolicy" };
  const leg = r.scheme === "https" ? "tls" : "cleartext";
  const cands: { p: EgressPolicy; i: number; h: string; s: number; type: string; body: { routes?: { methods: string[]; paths?: string[] }[] | null; effects?: D["cred"] } }[] = [];
  selected.forEach((p) => p.spec.rules.forEach((rule, i) => {
    const type = rule.https ? "https" : rule.http ? "http" : "tlsPassthrough";
    const body = rule.https || rule.http || { hosts: rule.tlsPassthrough!.hosts, ports: rule.tlsPassthrough!.ports };
    if ((type === "http" ? "cleartext" : "tls") !== leg) return;
    const ports = body.ports?.length ? body.ports : [type === "http" ? 80 : 443];
    if (!ports.includes(r.port)) return;
    body.hosts.forEach((h) => { const s = spec(h, r.host); if (s) cands.push({ p, i, h, s, type, body }); });
  }));
  if (!cands.length) return { ...base, decision: "deny", reason: "NoMatchingRule" };
  const audit = (p: EgressPolicy) => !asEnforce && (p.spec.enforcementMode || "Enforce") === "Audit";
  const enf = cands.filter((c) => !audit(c.p));
  const pool = enf.length ? enf : cands;
  const best = Math.max(...pool.map((c) => c.s));
  const deciding = pool.filter((c) => c.s === best);
  const top = deciding[0]!;
  const at = { policy: top.p, rule: top.i, host: top.h };
  if (deciding.some((c) => REJECTED[c.p.metadata.namespace + "/" + c.p.metadata.name])) return { ...base, ...at, decision: "deny", reason: "PolicyRejected" };
  if (top.type === "tlsPassthrough") return { ...base, ...at, decision: "allow", reason: "Allowed", verdict: "Passthrough" };
  if (r.conn) return { ...base, ...at, decision: "allow", reason: "Allowed", verdict: "Inspect" };
  const isAudit = audit(top.p);
  const routed = deciding.filter((c) => c.body.routes != null);
  if (deciding.some((c) => c.body.routes == null)) return { ...base, ...at, decision: "allow", reason: "Allowed", verdict: "Inspect", cred: top.body.effects };
  if (nonCanonical(r.path)) return { ...base, ...at, decision: isAudit ? "audit" : "deny", reason: "PathNotCanonical", verdict: "Inspect" };
  for (const c of routed) for (const rt of c.body.routes || []) {
    if (!rt.methods.includes(r.method)) continue;
    const t = rt.paths ? rt.paths.find((x) => pathMatch(x, r.path)) : "";
    if (t !== undefined) return { ...base, policy: c.p, rule: c.i, host: c.h, decision: "allow", reason: "Allowed", verdict: "Inspect", template: t || undefined, cred: c.body.effects };
  }
  return { ...base, ...at, decision: isAudit ? "audit" : "deny", reason: "NoMatchingRoute", verdict: "Inspect" };
}

const EVENT_REASON: Record<string, string> = { Allowed: "rule_matched", NoPolicy: "no_egress_policy", NoMatchingRule: "not_covered", PolicyRejected: "policy_rejected", NoMatchingRoute: "route_not_matched", PathNotCanonical: "path_not_canonical" };
const REASON_TEXT: Record<string, string> = {
  Allowed: "a rule allows it", NoPolicy: "no EgressPolicy selects the Sandbox, so it has no egress at all", NoMatchingRule: "no rule covers the host on this leg and port",
  PolicyRejected: "the most specific pattern naming the host belongs to a rejected policy, which keeps denying its hosts",
  NoMatchingRoute: "the host is Inspected and no route of its rules allows the method and path",
  PathNotCanonical: "the host's rules have routes and the path is one an upstream could read differently (encoded slash, dot or empty segment, non-ASCII), so it is refused, not normalised",
};
// internal/ctl credentialText's wording.
function credEffect(c: D["cred"]) {
  if (!c) return undefined;
  if (c.replaceHeaders) return "replaces " + c.replaceHeaders.map((h) => `header ${h.header.toLowerCase()} from ${h.credentialUri}` + (h.prefix ? `, prefix "${h.prefix}"` : "")).join("; ") + " (each only when the request carries it)";
  if (c.resignAwsSigV4) return "re-signs with AWS SigV4 using credentials from " + c.resignAwsSigV4.credentialUri;
  if (c.sandboxToken) return "attaches a Sandbox Token naming this Sandbox, audience " + c.sandboxToken.audience + ", in header boxe-sandbox-token";
  return undefined;
}

function explain(body: { namespace: string; labels: Record<string, string>; request: string; asEnforce?: boolean; draft?: EgressPolicy }): Explanation | string {
  const r = parse(body.request);
  if (typeof r === "string") return r;
  let pols = EGRESS;
  if (body.draft) { const k = body.draft.metadata.namespace + "/" + body.draft.metadata.name; pols = EGRESS.filter((p) => p.metadata.namespace + "/" + p.metadata.name !== k).concat([body.draft]); }
  const d = decide(body.namespace, body.labels, r, pols, body.asEnforce);
  const notes: string[] = [];
  if (r.query) notes.push("query ignored for matching: routes match the method and path only (P2.2), so requests that differ only in the query are decided alike (D58)");
  if (d.host) notes.push(`host pattern ${d.host} decided: it is the most specific pattern naming ${r.host} on ${r.scheme === "https" ? "tls" : "cleartext"} port ${r.port} (D19)`);
  if (d.decision === "audit") notes.push(`allowed only because the deciding rules are in Audit: Enforce would deny it with ${d.reason}; no credential is injected on a would-deny request (D43)`);
  const pk = d.policy ? d.policy.metadata.namespace + "/" + d.policy.metadata.name : undefined;
  const effect = d.decision === "allow" ? credEffect(d.cred) : undefined;
  return {
    request: body.request, sandbox: { namespace: body.namespace, labels: body.labels }, asEnforce: body.asEnforce, leg: r.scheme === "https" ? "tls" : "cleartext", host: r.host, port: r.port, path: r.path || undefined,
    decision: d.decision, verdict: d.verdict, reason: d.reason, policy: pk, rule: d.rule, hostPattern: d.host, template: d.template, mode: d.policy ? (d.decision === "audit" ? "Audit" : d.policy.spec.enforcementMode || "Enforce") : undefined,
    credential: effect, reasonText: REASON_TEXT[d.reason] || d.reason, ruleRef: pk ? `${pk} rules[${d.rule}] ${d.host}` : undefined, wouldDeny: d.decision === "audit" || undefined,
    pathError: d.reason === "PathNotCanonical" ? "path segment contains an encoded slash" : undefined, credentialEffect: effect,
    selected: d.selected.map((p) => ({ policy: p.metadata.namespace + "/" + p.metadata.name, mode: p.spec.enforcementMode || "Enforce" })),
    rejected: d.selected.filter((p) => REJECTED[p.metadata.namespace + "/" + p.metadata.name]).map((p) => ({ policy: p.metadata.namespace + "/" + p.metadata.name, reason: "Conflict", message: REJECTED[p.metadata.namespace + "/" + p.metadata.name]! })),
    notes,
  };
}

// ---------- events ----------

const events = new Map<string, DecisionEvent[]>();
function eventFor(s: MockSandbox, line: string, at: number): DecisionEvent[] {
  const r = parse(line);
  if (typeof r === "string") return [];
  const d = decide(s.namespace, labelsOf(s), r);
  const sandbox = { spiffe_id: `spiffe://${TRUST}/ns/${s.namespace}/sandbox/${s.name}`, namespace: s.namespace, name: s.name, sandbox_name: s.sandboxName, sandbox_uid: uuid(), pod_uid: s.podUID };
  const time = new Date(at).toISOString();
  const out: DecisionEvent[] = [];
  const ip = /^\d+\.\d+\.\d+\.\d+$/.test(r.host);
  if (!ip && Math.random() < 0.3) {
    const covered = d.reason !== "NoMatchingRule" && d.reason !== "NoPolicy";
    out.push({ time: new Date(at - 40).toISOString(), level: "INFO", msg: "boxe.decision", schema: 1, component: "dns-relay", instance: "boxe-node-" + s.node, stage: "dns",
      decision: covered ? "allow" : "deny", reason: covered ? "name_covered" : "name_not_covered", mode: "Enforce", sandbox, node: s.node,
      dns: { qname: r.host, qtype: "A", qclass: "IN", transport: "udp", rcode: covered ? "NOERROR" : "NXDOMAIN" } });
  }
  const e: DecisionEvent = { time, level: "INFO", msg: "boxe.decision", schema: 1, component: "egress-gateway", instance: "boxe-egress-6d9f7c-" + (Math.random() < 0.5 ? "k2x8q" : "p7m4w"),
    stage: r.conn || d.verdict === "Passthrough" ? "connection" : "request", decision: d.decision === "deny" ? "deny" : "allow", reason: EVENT_REASON[d.reason] || d.reason,
    mode: d.decision === "audit" || (d.policy?.spec.enforcementMode === "Audit" && d.decision === "allow") ? "Audit" : "Enforce", verdict: d.verdict, sandbox,
    tunnel_id: "t-" + Math.floor(Math.random() * 1e9).toString(16),
    destination: { authority: (ip ? r.host : "104.18." + ((Math.random() * 200) | 0) + "." + ((Math.random() * 250) | 0)) + ":" + r.port, host: r.host, port: r.port, transport: r.scheme === "https" ? "tls" : "cleartext", ...(r.scheme === "https" ? { sni: r.host } : {}) } };
  if (d.decision === "audit") e.would_deny = true;
  if (d.policy) { e.policy = { namespace: d.policy.metadata.namespace, name: d.policy.metadata.name, ...(d.reason === "PolicyRejected" ? { rejected: true } : {}) }; e.rule = { index: d.rule!, type: d.verdict === "Passthrough" ? "tlsPassthrough" : r.scheme, host: d.host }; }
  if (e.stage === "request") {
    e.request_id = "r-" + Math.floor(Math.random() * 1e9).toString(16);
    e.request = { method: r.method, path: r.path, query_present: r.query };
    if (d.decision === "allow" && d.cred) {
      const c = d.cred;
      if (c.replaceHeaders) {
        const h = c.replaceHeaders[0]!;
        const ref = k8sSecretOf(h.credentialUri);
        const sec = ref && SECRETS.find((x) => x.namespace === ref.namespace && x.name === ref.name);
        const failure = ref && !(GRANTS[s.namespace] || []).includes(ref.namespace) ? "NAMESPACE_NOT_GRANTED" : sec && !sec.enabled ? "SECRET_NOT_ENABLED" : undefined;
        const entry = { credential_uri: h.credentialUri, provider: parseURI(h.credentialUri)?.provider, injected: !failure, ...(failure ? { failure } : {}) };
        e.credential = { type: "replaceHeaders", headers: { [h.header.toLowerCase()]: entry }, injected: !failure };
        if (failure) { e.decision = "deny"; e.reason = "credential_refused"; e.credential.failure = failure; }
      } else if (c.resignAwsSigV4) e.credential = { type: "resignAwsSigV4", credential_uri: c.resignAwsSigV4.credentialUri, provider: parseURI(c.resignAwsSigV4.credentialUri)?.provider, injected: true };
      else if (c.sandboxToken) e.credential = { type: "sandboxToken", header: "boxe-sandbox-token", audience: c.sandboxToken.audience, injected: true };
    }
  }
  out.push(e);
  return out;
}
function seed(s: MockSandbox): DecisionEvent[] {
  const k = s.namespace + "/" + s.name;
  let list = events.get(k);
  if (!list) {
    list = [];
    if (s.state === "Running" && TRAFFIC[s.profile]) for (let i = 40; i > 0; i--) list.push(...eventFor(s, pick(TRAFFIC[s.profile]!), Date.now() - i * 4100 - Math.random() * 1500));
    list.reverse();
    events.set(k, list);
  }
  return list;
}

class FakeEventSource extends EventTarget {
  url: string; readyState = 0; withCredentials = false;
  onopen: ((e: Event) => void) | null = null; onerror: ((e: Event) => void) | null = null; onmessage: ((e: MessageEvent) => void) | null = null;
  private timer = 0;
  static readonly CONNECTING = 0; static readonly OPEN = 1; static readonly CLOSED = 2;
  constructor(url: string) {
    super();
    this.url = url;
    const u = new URL(url, location.href);
    const sb = u.searchParams.get("sandbox"), ns = u.searchParams.get("namespace");
    setTimeout(() => { this.readyState = 1; this.onopen?.(new Event("open")); }, 50);
    const next = () => {
      this.timer = window.setTimeout(next, 1500 + Math.random() * 2500);
      const pool = SANDBOXES.filter((s) => s.state === "Running" && (!sb || s.namespace + "/" + s.name === sb) && (!ns || s.namespace === ns));
      const s = pool[(Math.random() * pool.length) | 0];
      if (!s || !TRAFFIC[s.profile]) return;
      for (const e of eventFor(s, pick(TRAFFIC[s.profile]!), Date.now()).reverse()) {
        seed(s).unshift(e);
        if (e.stage !== "dns") { s.requests++; if (e.decision === "deny") s.blocked++; }
        this.dispatchEvent(new MessageEvent("decision", { data: JSON.stringify(e) }));
      }
    };
    this.timer = window.setTimeout(next, 1200);
  }
  close() { this.readyState = 2; clearTimeout(this.timer); }
}

// ---------- the rest of the API ----------

const tplLabels = (t: TemplateSpec) => ({ "boxe.dev/profile": t.profile });
const egressFor = (ns: string, labels: Record<string, string>) => EGRESS.filter((p) => p.metadata.namespace === ns && selects(p.spec.sandboxSelector, labels)).map(statusOf);
const ingressFor = (ns: string, labels: Record<string, string>) => INGRESS.filter((p) => p.metadata.namespace === ns && selects(p.spec.sandboxSelector, labels))
  .map((p) => ({ name: p.metadata.name, accepted: "True" as const, source: "computed" as const, ports: [...new Set(p.spec.rules.flatMap((r) => r.ports))] }));

function renderObjects(t: TemplateSpec) {
  const template = { apiVersion: "extensions.agents.x-k8s.io/v1beta1", kind: "SandboxTemplate", metadata: { name: t.name || "<name>", namespace: t.namespace, annotations: { "boxe.dev/console-spec": "{…}", ...(t.description ? { "boxe.dev/description": t.description } : {}) } },
    spec: { networkPolicyManagement: "Unmanaged", podTemplate: { metadata: { labels: { "boxe.dev/profile": t.profile || "<profile>" } }, spec: {
      runtimeClassName: "kata-qemu", automountServiceAccountToken: false, enableServiceLinks: false, nodeSelector: { "boxe.dev/sandbox-node": "true" },
      tolerations: [{ key: "boxe.dev/sandbox-node", operator: "Exists", effect: "NoSchedule" }],
      containers: [{ name: "main", image: t.image, ...(t.docker ? { securityContext: { privileged: true } } : {}), ports: (t.ports || []).map((p) => ({ containerPort: p, protocol: "TCP" })),
        env: [{ name: "SSL_CERT_FILE", value: "/etc/boxe/trust/ca-bundle.pem" }, ...(t.aws ? [{ name: "AWS_REGION", value: t.aws.region }, { name: "AWS_ACCESS_KEY_ID", value: "AKIABOXEPLACEHOLDER" }] : []), ...(t.env || [])],
        resources: { limits: { memory: t.memory, cpu: t.cpu } }, readinessProbe: { exec: { command: t.readiness }, periodSeconds: 5 } }],
    } } } };
  const warmPool = { apiVersion: "extensions.agents.x-k8s.io/v1beta1", kind: "SandboxWarmPool", metadata: { name: t.name || "<name>", namespace: t.namespace }, spec: { replicas: t.warmPool, sandboxTemplateRef: { name: t.name || "<name>" } } };
  return { template, warmPool };
}

function templateItem(t: TemplateSpec, foreign = false): TemplateItem {
  const { template, warmPool } = renderObjects(t);
  const run = SANDBOXES.filter((s) => s.namespace === t.namespace && s.template === t.name && s.state === "Running").length;
  return { spec: foreign ? null : t, template, warmPool: foreign ? null : warmPool, running: run, ready: Math.min(t.warmPool, Math.max(0, t.warmPool - 1)),
    egressPolicies: egressFor(t.namespace, tplLabels(t)), ingressPolicies: ingressFor(t.namespace, tplLabels(t)) };
}
function allTemplates(ns: string | null): TemplateItem[] {
  const items = TEMPLATES.filter(inNs(ns)).map((t) => templateItem(t));
  if (!ns || ns === FOREIGN_TEMPLATE.ns) {
    const base = TEMPLATES.find((t) => t.name === "ci-runner")!;
    items.push(templateItem({ ...base, name: FOREIGN_TEMPLATE.name, description: "" }, true));
  }
  return items;
}

const DNS1123 = /^[a-z0-9]([-a-z0-9]*[a-z0-9])?$/;
function checkEgress(o: EgressPolicy): CheckResult {
  const invalid: CheckResult["invalid"] = [], findings: CheckResult["findings"] = [];
  if (!o.metadata.name) invalid.push({ field: "metadata.name", message: "Required: give the policy a name." });
  else if (!DNS1123.test(o.metadata.name)) invalid.push({ field: "metadata.name", message: "Use lowercase letters, numbers and hyphens, up to 63 characters." });
  o.spec.rules.forEach((r, i) => {
    const t = r.https ? "https" : r.http ? "http" : "tlsPassthrough", b = r.https || r.http || r.tlsPassthrough!;
    if (!b.hosts.length) invalid.push({ field: `spec.rules[${i}].${t}.hosts`, message: "Add at least one host." });
    b.hosts.forEach((h, j) => { if (!/^(\*|(\*\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+)$/.test(h)) invalid.push({ field: `spec.rules[${i}].${t}.hosts[${j}]`, message: `"${h}" isn't a host pattern. Use a name, *.name (one label) or *.` }); });
    if (t === "tlsPassthrough" && !(r.tlsPassthrough!.ports || []).length) invalid.push({ field: `spec.rules[${i}].tlsPassthrough.ports`, message: "Ports are required for a passthrough rule." });
    const body = r.https || r.http;
    body?.routes?.forEach((rt, j) => {
      if (!rt.methods.length) invalid.push({ field: `spec.rules[${i}].${t}.routes[${j}].methods`, message: `Route ${j + 1} needs at least one method.` });
      (rt.paths || []).forEach((p) => { if (!p.startsWith("/")) invalid.push({ field: `spec.rules[${i}].${t}.routes[${j}].paths`, message: `Path "${p}" must start with /.` }); });
    });
    const c = body?.effects;
    c?.replaceHeaders?.forEach((h, j) => { if (h.credentialUri !== undefined && !parseURI(h.credentialUri)) invalid.push({ field: `spec.rules[${i}].${t}.effects.replaceHeaders[${j}].credentialUri`, message: "Enter a credential URI, like boxe-secret://k8s.boxe.dev/<namespace>/<secret>/<key>." }); });
    const arn = awsRoleOf(c?.resignAwsSigV4?.credentialUri);
    if (arn !== null && !/^arn:aws:iam::\d{12}:role\/[\w+=,.@/-]+$/.test(arn)) invalid.push({ field: `spec.rules[${i}].${t}.effects.resignAwsSigV4.credentialUri`, message: "Enter an IAM role ARN, like arn:aws:iam::123456789012:role/name." });
    if (c && (body!.routes == null || body!.routes.some((rt) => !rt.paths || rt.paths.some((p) => p.includes("**"))))) findings.push({ code: "BX306", severity: "warning", message: `Rule ${i + 1}: this credential is sent on every path. An endpoint that echoes request headers would show it to the Sandbox. List the paths it needs.` });
    if (b.hosts.includes("*")) findings.push({ code: "BX101", severity: "warning", message: `Rule ${i + 1}: any host. These Sandboxes can reach the whole internet through this rule.` });
  });
  if (!o.spec.rules.length) findings.push({ code: "BX001", severity: "info", message: "With no rules it allows nothing." });
  if (o.metadata.namespace === "platform" && !["docs-writer", "team-baseline"].includes(o.metadata.name) && o.spec.rules.some((r) => r.https?.hosts.includes("api.github.com") && !r.https.effects))
    findings.push({ code: "BX201", severity: "error", message: "Conflicts with platform/docs-writer rule 0 on api.github.com: they'd add different credentials. Both policies would be switched off for Sandboxes labelled boxe.dev/profile=docs." });
  return { invalid, findings, yaml: toYAML(o) };
}
function checkIngress(o: IngressPolicy): CheckResult {
  const invalid: CheckResult["invalid"] = [], findings: CheckResult["findings"] = [];
  if (!o.metadata.name) invalid.push({ field: "metadata.name", message: "Required: give the policy a name." });
  const prof = o.spec.sandboxSelector.matchLabels?.["boxe.dev/profile"];
  const declared = new Set(TEMPLATES.filter((t) => t.namespace === o.metadata.namespace && (!prof || t.profile === prof)).flatMap((t) => t.ports));
  o.spec.rules.forEach((r, i) => {
    if (!r.ports.length || r.ports.some((n) => !(n > 0 && n < 65536))) invalid.push({ field: `spec.rules[${i}].ports`, message: "Enter one or more ports, 1 to 65535." });
    r.ports.filter((n) => n > 0 && !declared.has(n)).forEach((n) => findings.push({ code: "port-undeclared", severity: "warning", message: `Port ${n} isn't declared by any template it selects, so connections to it are refused anyway.` }));
    if (!r.from.length) invalid.push({ field: `spec.rules[${i}].from`, message: "Add at least one kind of caller." });
    r.from.forEach((f, j) => {
      if (f.groups && !f.groups.length) invalid.push({ field: `spec.rules[${i}].from[${j}].groups`, message: "Name at least one group." });
      if (f.emails && (!f.emails.length || f.emails.some((x) => !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(x)))) invalid.push({ field: `spec.rules[${i}].from[${j}].emails`, message: "Check the email addresses." });
      if (f.spiffeIDs && (!f.spiffeIDs.length || f.spiffeIDs.some((x) => !x.startsWith(`spiffe://${TRUST}/ns/`)))) invalid.push({ field: `spec.rules[${i}].from[${j}].spiffeIDs`, message: `Service IDs look like spiffe://${TRUST}/ns/<team>/sa/<service-account>.` });
    });
  });
  return { invalid, findings, yaml: toYAML(o) };
}
function renderTemplate(t: TemplateSpec): RenderResult {
  const invalid: RenderResult["invalid"] = [], warnings: RenderResult["warnings"] = [];
  if (!t.name) invalid.push({ field: "name", message: "Give the template a name." });
  else if (!DNS1123.test(t.name) || t.name.length > 50) invalid.push({ field: "name", message: "Use lowercase letters, numbers and hyphens, up to 50 characters." });
  if (!t.profile) invalid.push({ field: "profile", message: "Choose the label that picks this template's policies." });
  else if (!egressFor(t.namespace, tplLabels(t)).length) warnings.push({ field: "profile", message: `No Egress Policy selects boxe.dev/profile=${t.profile} yet, so Sandboxes from this template won't reach anything, DNS included. Create one before people use it.` });
  if (!t.image) invalid.push({ field: "image", message: "Enter an image reference." });
  else if (!/sandbox-base/.test(t.image)) warnings.push({ field: "image", message: "Images not built from boxe's base image don't trust the egress gateway's certificate unless they install /etc/boxe/trust/ca-bundle.pem themselves." });
  if ((t.ports || []).some((p) => !(p > 0 && p < 65536))) invalid.push({ field: "ports", message: "Ports are numbers from 1 to 65535." });
  (t.env || []).forEach((e, i) => {
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(e.name)) invalid.push({ field: `env[${i}].name`, message: `"${e.name}" isn't a valid variable name.` });
    else if (/(TOKEN|SECRET|PASSWORD|API_?KEY|PRIVATE|CREDENTIAL)/i.test(e.name) && e.value && !/placeholder/i.test(e.value)) warnings.push({ field: `env[${i}].value`, message: `${e.name} looks like a credential. Anything in a template is inside the VM. Put a placeholder here and add the real value with a header credential in an Egress Policy.` });
  });
  if (!(t.readiness || []).length) invalid.push({ field: "readiness", message: "Enter the command that says the Sandbox is ready." });
  if (!(t.warmPool >= 0 && t.warmPool <= 50)) invalid.push({ field: "warmPool", message: "Keep between 0 and 50 warm." });
  const { template, warmPool } = renderObjects(t);
  return { template, warmPool, yaml: toYAML(template) + "\n---\n" + toYAML(warmPool), invalid, warnings };
}

function overview(ns: string | null): Overview {
  const list = SANDBOXES.filter(inNs(ns));
  list.forEach(tick);
  const running = list.filter((s) => s.state === "Running");
  const req = running.reduce((n, s) => n + s.requests, 0), blk = running.reduce((n, s) => n + s.blocked, 0);
  const rnd = (i: number) => { const x = Math.sin(i * 12.9898 + (ns || "").length * 7) * 43758.5453; return x - Math.floor(x); };
  const now = Math.floor(Date.now() / 60000) * 60000;
  const series = Array.from({ length: 60 }, (_, i) => {
    const a = Math.round((req - blk) / 60 * (0.75 + rnd(i) * 0.5)), b = Math.round(blk / 60 * (0.6 + rnd(i + 99) * 0.8));
    return { t: new Date(now - (59 - i) * 60000).toISOString(), allowed: a, blocked: b, wouldBlock: Math.round(a * 0.01 * rnd(i + 7)) };
  });
  const attention: Overview["attention"] = [];
  if (!ns || ns === "platform") attention.push({ kind: "policy-conflict", title: "docs-writer and team-baseline conflict", detail: "They disagree about a credential for the same host, so both are switched off. Running Sandboxes labelled boxe.dev/profile=docs are blocked from every host they name.", link: "#policies/platform/docs-writer" });
  if (!ns || ns === "ci") attention.push({ kind: "secret-not-enabled", title: "Secret ci/github-ci isn't enabled for boxe", detail: "ci-runner uses it, so its Sandboxes can't use that credential. Add the label boxe.dev/credential: \"true\" to the Secret.", link: "#credentials" });
  if (!ns || ns === "ci") attention.push({ kind: "secret-not-granted", title: "Sandboxes in ci may not read Secrets in ci", detail: "ci/ci-runner names Secret ci/github-ci, but the grant table (boxe-system/boxe-credprovider-k8s-grants) does not grant ci the namespace ci, so requests that need it are refused (NAMESPACE_NOT_GRANTED). A cluster admin adds the grant.", link: "#credentials" });
  return {
    running: running.length, other: list.length - running.length, requests: series.reduce((n, b) => n + b.allowed + b.blocked, 0), blocked: series.reduce((n, b) => n + b.blocked, 0),
    wouldBlock: series.reduce((n, b) => n + b.wouldBlock, 0), since: new Date(now - 60 * 60000).toISOString(),
    policiesRejected: EGRESS.filter(inNs(ns)).filter((p) => REJECTED[p.metadata.namespace + "/" + p.metadata.name]).length, series,
    mostBlocked: running.filter((s) => s.blocked).sort((a, b) => b.blocked - a.blocked).slice(0, 8).map((s) => ({ namespace: s.namespace, name: s.name, template: s.template, requests: s.requests, blocked: s.blocked })),
    attention,
  };
}

function sandboxes(q: URLSearchParams): SandboxList {
  const ns = q.get("namespace");
  let rows = SANDBOXES.filter(inNs(ns));
  rows.forEach(tick);
  const mine = rows.filter((s) => s.creator === ME).length, everyone = rows.length;
  if (q.get("owner") === "me") rows = rows.filter((s) => s.creator === ME);
  if (q.get("template")) rows = rows.filter((s) => s.template === q.get("template"));
  if (q.get("blocked")) rows = rows.filter((s) => s.blocked > 0);
  const text = (q.get("q") || "").toLowerCase();
  if (text) rows = rows.filter((s) => s.name.toLowerCase().includes(text) || s.creator.toLowerCase().includes(text));
  const counts = { all: rows.length, Running: 0, Starting: 0, Problem: 0 };
  rows.forEach((s) => counts[s.state]++);
  if (q.get("state")) rows = rows.filter((s) => s.state === q.get("state"));
  const sort = q.get("sort") || "newest";
  rows = rows.slice().sort(sort === "oldest" ? (a, b) => a.createdAt.localeCompare(b.createdAt) : sort === "name" ? (a, b) => a.name.localeCompare(b.name)
    : sort === "blocked" ? (a, b) => b.blocked - a.blocked || a.name.localeCompare(b.name) : (a, b) => b.createdAt.localeCompare(a.createdAt));
  const page = Number(q.get("page") || 0), size = Number(q.get("size") || 50);
  return { items: rows.slice(page * size, (page + 1) * size).map(({ namespace, name, template, state, detail, creator, createdAt, requests, blocked }) => ({ namespace, name, template, state, detail, creator, createdAt, requests, blocked })),
    total: rows.length, counts, mine, everyone };
}

function summary(s: MockSandbox): SandboxSummary {
  tick(s);
  const running = s.state === "Running";
  const labels = labelsOf(s);
  const eg = egressFor(s.namespace, labels), ing = ingressFor(s.namespace, labels);
  const recorded = Date.now() - ((Math.random() * 40) | 0) * 60000;
  return {
    name: s.name, namespace: s.namespace, template: s.template, warmPool: s.template, creator: s.creator, bound: running || s.state === "Problem" ? s.state !== "Problem" : false,
    state: s.state === "Problem" ? "Ambiguous" : running ? "Claimed" : "NotBound", sandbox: s.sandboxName, pod: running ? s.pod : undefined, podUID: running ? s.podUID : undefined,
    node: running ? s.node : undefined, podPhase: running ? "Running" : s.state === "Problem" ? "Failed" : "Pending",
    spiffeID: `spiffe://${TRUST}/ns/${s.namespace}/sandbox/${s.name}`,
    certificate: running ? { issued: true, known: true, serial: hexSerial(), notAfter: new Date(recorded + 3600000).toISOString(), recordedAt: new Date(recorded).toISOString() } : { issued: false, known: false },
    labels, egressPolicies: eg, ingressPolicies: ing,
    hostnames: s.ports.map((p) => ({ port: p, host: `${p}-${s.name}.${s.namespace}.${INGRESS_DOMAIN}`, openedBy: ing.map((x) => x.name) })),
    warnings: [...(!eg.length ? ["no EgressPolicy selects this Sandbox: it has no egress at all, not even DNS"] : []), ...(eg.some((p) => p.accepted === "False") ? eg.filter((p) => p.accepted === "False").map((p) => `EgressPolicy ${p.name} is not Accepted (Conflict): it allows nothing`) : []), ...(s.state === "Starting" ? ["the claim is not bound to a Sandbox yet"] : [])],
    createdAt: s.createdAt, ports: s.ports,
  };
}
const hexSerial = () => Array.from({ length: 16 }, () => "0123456789abcdef"[(Math.random() * 16) | 0]).join("");

function credentials(ns: string | null): Credentials {
  const vis = (n: string) => SECRETS.some((x) => x.namespace === n);
  const secrets: Credentials["secrets"] = SECRETS.filter(inNs(ns)).map((s) => ({ ...s, visible: true, usedBy: [] }));
  const roles: Credentials["roles"] = [];
  const others: Credentials["others"] = [];
  EGRESS.filter(inNs(ns)).forEach((p) => p.spec.rules.forEach((r, i) => {
    const e = (r.https || r.http)?.effects;
    const pol = p.metadata.namespace + "/" + p.metadata.name;
    const uses: { header: string; uri: string; sigv4: boolean }[] = (e?.replaceHeaders || []).filter((h) => h.credentialUri).map((h) => ({ header: h.header, uri: h.credentialUri!, sigv4: false }));
    if (e?.resignAwsSigV4) uses.push({ header: "Authorization (SigV4)", uri: e.resignAwsSigV4.credentialUri, sigv4: true });
    for (const u of uses) {
      const ref = k8sSecretOf(u.uri);
      const arn = awsRoleOf(u.uri);
      if (ref) {
        let s = secrets.find((x) => x.namespace === ref.namespace && x.name === ref.name);
        if (!s) {
          const known = SECRETS.find((x) => x.namespace === ref.namespace && x.name === ref.name);
          s = { namespace: ref.namespace, name: ref.name, visible: vis(ref.namespace), exists: !!known, enabled: !!known?.enabled, usedBy: [] };
          secrets.push(s);
        }
        s.usedBy!.push({ policy: pol, rule: i, header: u.header, key: u.sigv4 ? "AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY" : ref.key || "", uri: u.uri, granted: (GRANTS[p.metadata.namespace] || []).includes(ref.namespace) });
      } else if (arn !== null) {
        let x = roles.find((y) => y.arn === arn);
        if (!x) {
          const issuer = "issuer.boxe.acme.dev";
          x = { arn, namespace: p.metadata.namespace, usedBy: [], trustPolicy: JSON.stringify({ Version: "2012-10-17", Statement: [{ Effect: "Allow", Principal: { Federated: `arn:aws:iam::${arn.split(":")[4]}:oidc-provider/${issuer}` }, Action: "sts:AssumeRoleWithWebIdentity", Condition: { StringEquals: { [issuer + ":aud"]: "sts.amazonaws.com" }, StringLike: { [issuer + ":sub"]: `spiffe://${TRUST}/ns/${p.metadata.namespace}/sandbox/*` } } }] }) };
          roles.push(x);
        }
        if (!x.usedBy!.includes(pol)) x.usedBy!.push(pol);
      } else {
        let o = others.find((y) => y.uri === u.uri);
        if (!o) { o = { uri: u.uri, provider: parseURI(u.uri)?.provider || "", usedBy: [] }; others.push(o); }
        if (!o.usedBy!.includes(pol)) o.usedBy!.push(pol);
      }
    }
  }));
  const grants = Object.fromEntries(Object.entries(GRANTS).filter(([k]) => !ns || k === ns));
  return { secrets, roles, others, grants: { readable: true, grants }, issuer: "https://issuer.boxe.acme.dev", audience: "boxe-ingress" };
}

// ---------- routing ----------

class HttpError { constructor(public status: number, public message: string, public reason = "ConsoleError") {} }
const nf = (what: string) => new HttpError(404, `There's no ${what}.`, "NotFound");
const key = (ns: string, name: string) => ns + "/" + name;

function handle(method: string, url: URL, body: unknown): unknown {
  const p = url.pathname.replace(/^\/api\//, "").split("/").map(decodeURIComponent);
  const q = url.searchParams, ns = q.get("namespace") || null;
  const [a, b, c] = p;
  if (method === "GET" && a === "session") return session();
  if (method === "GET" && a === "health") return { state: "ok", items: [
    { name: "Egress schema sentinel", ok: true, detail: "Present" }, { name: "Ingress schema sentinel", ok: true, detail: "Present" },
    { name: "Egress gateway", ok: true, detail: "2 of 2 ready" }, { name: "Ingress gateway", ok: true, detail: "2 of 2 ready" },
    { name: "Sandbox nodes", ok: true, detail: "3 of 3 enforcing" }, { name: "Decision events", ok: true, detail: "Following 7 pods" }] };
  if (method === "GET" && a === "overview") return overview(ns);
  if (a === "sandboxes") {
    if (method === "GET" && !b) return sandboxes(q);
    if (method === "POST" && !b) {
      const r = body as { namespace: string; name: string; template: string };
      if (SANDBOXES.some((s) => s.namespace === r.namespace && s.name === r.name)) throw new HttpError(409, `There's already a Sandbox called ${r.name} in ${r.namespace}.`, "AlreadyExists");
      const t = TEMPLATES.find((x) => x.namespace === r.namespace && x.name === r.template);
      if (!t) throw nf("template " + r.template);
      const s: MockSandbox = { namespace: r.namespace, name: r.name, template: t.name, profile: t.profile, state: "Starting", creator: ME, createdAt: new Date().toISOString(), requests: 0, blocked: 0,
        node: "sbx-2", pod: t.name + "-" + r5(), podUID: uuid(), sandboxName: t.name + "-" + r5(), readyAt: Date.now() + 6000, ports: t.ports.slice() };
      SANDBOXES.unshift(s);
      return [201, summary(s)];
    }
    const s = SANDBOXES.find((x) => x.namespace === b && x.name === c);
    if (!s) throw nf(`Sandbox ${b}/${c}`);
    if (method === "GET") return summary(s);
    if (method === "DELETE") { SANDBOXES.splice(SANDBOXES.indexOf(s), 1); return [204, undefined]; }
  }
  if (method === "GET" && a === "warmpools") return TEMPLATES.filter(inNs(ns)).map((t): WarmPool => ({ namespace: t.namespace, name: t.name, template: t.name, replicas: t.warmPool, ready: Math.max(0, t.warmPool - ((t.name.length % 3))) }));
  if (method === "GET" && a === "events" && b === "recent") {
    const sb = q.get("sandbox"), limit = Number(q.get("limit") || 200);
    const pool = SANDBOXES.filter((s) => s.state === "Running" && (!sb || key(s.namespace, s.name) === sb) && (!ns || s.namespace === ns));
    const items = pool.flatMap(seed).sort((x, y) => y.time.localeCompare(x.time)).slice(0, limit);
    return { items };
  }
  if (method === "POST" && a === "explain") { const r = explain(body as Parameters<typeof explain>[0]); if (typeof r === "string") throw new HttpError(400, r, "Invalid"); return r; }
  if (a === "egresspolicies") {
    const item = (o: EgressPolicy): PolicyItem<EgressPolicy> => ({ object: o, status: statusOf(o), selects: SANDBOXES.filter((s) => s.state === "Running" && s.namespace === o.metadata.namespace && selects(o.spec.sandboxSelector, labelsOf(s))).length });
    if (method === "GET" && !b) return EGRESS.filter(inNs(ns)).map(item);
    if (method === "POST" && b === "check") return checkEgress((body as { object: EgressPolicy }).object);
    if (method === "POST" && !b) {
      const o = (body as { object: EgressPolicy }).object;
      if (EGRESS.some((x) => key(x.metadata.namespace, x.metadata.name) === key(o.metadata.namespace, o.metadata.name))) throw new HttpError(409, `${o.metadata.namespace}/${o.metadata.name} already exists.`, "AlreadyExists");
      const n = { ...o, metadata: { ...o.metadata, resourceVersion: "1", uid: uuid() } }; EGRESS.push(n); return [201, item(n)];
    }
    const i = EGRESS.findIndex((x) => x.metadata.namespace === b && x.metadata.name === c);
    if (i < 0) throw nf(`Egress Policy ${b}/${c}`);
    if (method === "GET") return item(EGRESS[i]!);
    if (method === "PUT") {
      const o = (body as { object: EgressPolicy }).object;
      if (o.metadata.resourceVersion !== EGRESS[i]!.metadata.resourceVersion) throw new HttpError(409, "Someone changed this policy since you opened it. Reload it and make your change again.", "Conflict");
      EGRESS[i] = { ...o, metadata: { ...o.metadata, resourceVersion: String(Number(o.metadata.resourceVersion || 0) + 1) } }; return item(EGRESS[i]!);
    }
    if (method === "DELETE") { EGRESS.splice(i, 1); return [204, undefined]; }
  }
  if (a === "ingresspolicies") {
    const item = (o: IngressPolicy): PolicyItem<IngressPolicy> => ({ object: o, status: { name: o.metadata.name, accepted: "True", source: "computed" }, selects: SANDBOXES.filter((s) => s.state === "Running" && s.namespace === o.metadata.namespace && selects(o.spec.sandboxSelector, labelsOf(s))).length });
    if (method === "GET" && !b) return INGRESS.filter(inNs(ns)).map(item);
    if (method === "POST" && b === "check") return checkIngress((body as { object: IngressPolicy }).object);
    if (method === "POST" && !b) { const o = (body as { object: IngressPolicy }).object; INGRESS.push(o); return [201, item(o)]; }
    const i = INGRESS.findIndex((x) => x.metadata.namespace === b && x.metadata.name === c);
    if (i < 0) throw nf(`Ingress Policy ${b}/${c}`);
    if (method === "GET") return item(INGRESS[i]!);
    if (method === "PUT") { INGRESS[i] = (body as { object: IngressPolicy }).object; return item(INGRESS[i]!); }
    if (method === "DELETE") { INGRESS.splice(i, 1); return [204, undefined]; }
  }
  if (a === "templates") {
    if (method === "GET" && !b) return allTemplates(ns);
    if (method === "POST" && b === "render") return renderTemplate((body as { spec: TemplateSpec }).spec);
    if (method === "POST" && !b) {
      const t = (body as { spec: TemplateSpec }).spec;
      if (TEMPLATES.some((x) => x.namespace === t.namespace && x.name === t.name)) throw new HttpError(409, `${t.namespace}/${t.name} already exists.`, "AlreadyExists");
      TEMPLATES.push(t); return [201, templateItem(t)];
    }
    const i = TEMPLATES.findIndex((x) => x.namespace === b && x.name === c);
    if (i < 0) throw nf(`template ${b}/${c}`);
    if (method === "PUT") { TEMPLATES[i] = (body as { spec: TemplateSpec }).spec; return templateItem(TEMPLATES[i]!); }
    if (method === "DELETE") { TEMPLATES.splice(i, 1); return [204, undefined]; }
  }
  if (method === "GET" && a === "credentials") return credentials(ns);
  throw new HttpError(404, `The mock has no ${method} ${url.pathname}.`);
}

export function installMock(): void {
  const real = window.fetch.bind(window);
  window.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url, location.href);
    if (!url.pathname.startsWith("/api/")) return real(input, init);
    const method = (init?.method || "GET").toUpperCase();
    await new Promise((r) => setTimeout(r, 60 + Math.random() * 120));
    if (method !== "GET" && method !== "HEAD" && new Headers(init?.headers).get("X-Boxe-Console") !== "1") return json(403, { error: { message: "Writes need the X-Boxe-Console header.", reason: "ConsoleError" } });
    try {
      const out = handle(method, url, init?.body ? JSON.parse(String(init.body)) : undefined);
      if (Array.isArray(out) && out.length === 2 && typeof out[0] === "number") return out[0] === 204 ? new Response(null, { status: 204 }) : json(out[0], out[1]);
      return json(200, out);
    } catch (e) {
      if (e instanceof HttpError) return json(e.status, { error: { message: e.message, reason: e.reason } });
      return json(500, { error: { message: String(e), reason: "ConsoleError" } });
    }
  };
  (window as unknown as { EventSource: unknown }).EventSource = FakeEventSource;
  console.info("boxe console: using the in-browser mock (" + MOCK_MARKER + ")");
}

const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
