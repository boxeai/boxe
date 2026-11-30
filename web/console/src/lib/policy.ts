// Turning the editors' forms into EgressPolicy and IngressPolicy objects and
// back. Validation, lint and decisions are the server's (check, explain);
// this only shapes the object.

import type { CallerSelector, Effects, EgressPolicy, EgressRule, HTTPSRule, IngressPolicy, LabelSelector, ObjectMeta } from "../api/types";

export const API_VERSION = "boxe.samueltorres.github.io/v1alpha1";
export const PROFILE = "boxe.dev/profile";
export const METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];

export type RuleType = "https" | "http" | "tlsPassthrough";

export function ruleOf(r: EgressRule): { type: RuleType; body: HTTPSRule & { ports?: number[] } } {
  if (r.https) return { type: "https", body: r.https };
  if (r.http) return { type: "http", body: r.http };
  return { type: "tlsPassthrough", body: { hosts: r.tlsPassthrough?.hosts || [], ports: r.tlsPassthrough?.ports || [] } };
}

export const modeOf = (p: EgressPolicy) => p.spec.enforcementMode || "Enforce";

/** "Sandboxes labelled boxe.dev/profile=coding", "every Sandbox in research", or the selector as written. */
export function selectorText(sel: LabelSelector | undefined, ns: string): { every: boolean; text: string } {
  const ml = Object.entries(sel?.matchLabels || {});
  const me = sel?.matchExpressions || [];
  if (!ml.length && !me.length) return { every: true, text: `every Sandbox in ${ns}` };
  const parts = ml.map(([k, v]) => `${k}=${v}`).concat(me.map((e) => `${e.key} ${e.operator}${e.values?.length ? " (" + e.values.join(", ") + ")" : ""}`));
  return { every: false, text: parts.join(", ") };
}

const list = (s: string) => s.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
const nums = (s: string) => list(s).map((x) => (/^\d+$/.test(x) ? Number(x) : NaN));

// ---------- Credential URIs (P5.9, D90) ----------

export const PROVIDER_K8S = "k8s.boxe.dev";
export const PROVIDER_AWS = "aws.boxe.dev";
const SCHEME = "boxe-secret://";

/** The provider and path segments of a boxe-secret:// URI, or null. The server checks the full grammar. */
export function parseURI(uri: string | undefined): { provider: string; segments: string[] } | null {
  if (!uri || !uri.startsWith(SCHEME)) return null;
  const [provider, ...segments] = uri.slice(SCHEME.length).split("/");
  return provider && segments.length >= 2 ? { provider, segments } : null;
}

/** The Secret a k8s.boxe.dev URI names: <namespace>/<secret>[/<key>]. */
export function k8sSecretOf(uri: string | undefined): { namespace: string; name: string; key?: string } | null {
  const u = parseURI(uri);
  if (!u || u.provider !== PROVIDER_K8S || u.segments.length > 3) return null;
  return { namespace: u.segments[0]!, name: u.segments[1]!, key: u.segments[2] };
}

export const k8sURI = (...segments: string[]) => SCHEME + PROVIDER_K8S + "/" + segments.join("/");
export const awsRoleURI = (arn: string) => SCHEME + PROVIDER_AWS + "/role/" + arn;

/** The role ARN of an aws.boxe.dev URI, or null. */
export function awsRoleOf(uri: string | undefined): string | null {
  const u = parseURI(uri);
  if (!u || u.provider !== PROVIDER_AWS || u.segments[0] !== "role") return null;
  return u.segments.slice(1).join("/");
}

// ---------- Egress ----------

export type RouteForm = { methods: string[]; paths: string; caseInsensitive?: boolean };
/**
 * The form edits one replaceHeaders entry with a credentialUri, an AWS role,
 * or a Sandbox Token. Effects it cannot show (several headers, a sandboxJwt,
 * static AWS keys) are kept as written, in keep.
 */
export type CredForm = {
  kind: "none" | "header" | "aws" | "token"; name: string; prefix: string; uri: string; role: string;
  endpoint?: { region: string; service: string }; keep?: Effects;
};
export type RuleForm = { type: RuleType; hosts: string; ports: string; routesMode: "some" | "any"; routes: RouteForm[]; cred: CredForm; allowCleartextCredential?: boolean };
export type Orig = { ns: string; name: string; meta: ObjectMeta };
export type SelForm = { sel: "profile" | "all" | "custom"; profile: string; custom?: LabelSelector };
export type PolicyForm = SelForm & { orig: Orig | null; ns: string; name: string; mode: "Audit" | "Enforce"; rules: RuleForm[] };

export const newCred = (): CredForm => ({ kind: "none", name: "Authorization", prefix: "Bearer ", uri: "", role: "" });

function credForm(e: Effects | undefined): CredForm {
  const h = e?.replaceHeaders;
  if (h?.length) {
    const one = h.length === 1 ? h[0] : undefined;
    return one?.credentialUri
      ? { ...newCred(), kind: "header", name: one.header, prefix: one.prefix || "", uri: one.credentialUri }
      : { ...newCred(), kind: "header", keep: e };
  }
  if (e?.resignAwsSigV4) {
    const arn = awsRoleOf(e.resignAwsSigV4.credentialUri);
    return arn !== null ? { ...newCred(), kind: "aws", role: arn, endpoint: e.resignAwsSigV4.endpoint } : { ...newCred(), kind: "aws", keep: e };
  }
  if (e?.sandboxToken) return { ...newCred(), kind: "token" };
  return newCred();
}

function effectsOf(c: CredForm, audience: string): Effects | undefined {
  if (c.kind === "none") return undefined;
  if (c.keep) return c.keep;
  if (c.kind === "header") return { replaceHeaders: [{ header: c.name, ...(c.prefix ? { prefix: c.prefix } : {}), credentialUri: c.uri }] };
  if (c.kind === "aws") return { resignAwsSigV4: { credentialUri: awsRoleURI(c.role), ...(c.endpoint ? { endpoint: c.endpoint } : {}) } };
  return { sandboxToken: { audience: audience || "boxe-ingress" } };
}

/** One line for a rule's effects, as the policy views show them. */
export function effectsText(e: Effects | undefined): string {
  if (!e) return "";
  if (e.replaceHeaders?.length) return e.replaceHeaders.map((h) => h.sandboxJwt ? `${h.header}: a Sandbox JWT for ${h.sandboxJwt.audiences.join(", ")}` : `${h.header} from ${h.credentialUri}`).join("; ");
  if (e.resignAwsSigV4) {
    const arn = awsRoleOf(e.resignAwsSigV4.credentialUri);
    return arn !== null ? `AWS SigV4 as role ${arn}` : `AWS SigV4 with the keys in ${e.resignAwsSigV4.credentialUri}`;
  }
  if (e.sandboxToken) return "Sandbox Token";
  return "";
}
export const newRule = (): RuleForm => ({ type: "https", hosts: "", ports: "", routesMode: "some", routes: [{ methods: ["GET"], paths: "" }], cred: newCred() });

export function selForm(sel: LabelSelector | undefined): SelForm {
  const ml = Object.entries(sel?.matchLabels || {});
  const me = sel?.matchExpressions || [];
  if (!ml.length && !me.length) return { sel: "all", profile: "" };
  const first = ml[0];
  if (ml.length === 1 && !me.length && first && first[0] === PROFILE) return { sel: "profile", profile: first[1] };
  return { sel: "custom", profile: "", custom: sel };
}

export function selObject(f: SelForm): LabelSelector {
  if (f.sel === "custom" && f.custom) return f.custom;
  if (f.sel === "profile") return { matchLabels: { [PROFILE]: f.profile } };
  return {};
}

/** Labels a Sandbox selected by this form would carry, for "Try it". */
export function selLabels(f: SelForm): Record<string, string> {
  if (f.sel === "profile") return { [PROFILE]: f.profile };
  if (f.sel === "custom") return { ...(f.custom?.matchLabels || {}) };
  return {};
}

export function policyForm(p: EgressPolicy | null, ns: string): PolicyForm {
  if (!p) return { orig: null, ns, name: "", mode: "Audit", sel: "profile", profile: "", rules: [newRule()] };
  return {
    orig: { ns: p.metadata.namespace, name: p.metadata.name, meta: p.metadata },
    ns: p.metadata.namespace, name: p.metadata.name, mode: modeOf(p), ...selForm(p.spec.sandboxSelector),
    rules: (p.spec.rules || []).map((r) => {
      const { type, body } = ruleOf(r);
      const cred = credForm(body.effects);
      const routes = body.routes;
      return {
        type, hosts: body.hosts.join(", "), ports: (body.ports || []).join(", "),
        routesMode: routes == null ? "any" : "some",
        routes: routes == null ? [{ methods: ["GET"], paths: "" }] : routes.map((rt) => ({ methods: [...rt.methods], paths: (rt.paths || []).join("\n"), caseInsensitive: rt.caseInsensitive })),
        cred, allowCleartextCredential: r.http?.allowCleartextCredential,
      };
    }),
  };
}

export function policyObject(f: PolicyForm, audience: string): EgressPolicy {
  const meta: ObjectMeta = f.orig ? { ...f.orig.meta } : { name: f.name, namespace: f.ns };
  meta.name = f.orig ? f.orig.name : f.name;
  meta.namespace = f.orig ? f.orig.ns : f.ns;
  delete (meta as Partial<ObjectMeta>).creationTimestamp;
  const rules: EgressRule[] = f.rules.map((r) => {
    const hosts = list(r.hosts.toLowerCase());
    const ports = nums(r.ports);
    if (r.type === "tlsPassthrough") return { tlsPassthrough: { hosts, ports } };
    const body: HTTPSRule = { hosts };
    if (ports.length) body.ports = ports;
    body.routes = r.routesMode === "any" ? null : r.routes.map((rt) => {
      const paths = rt.paths.split(/\n|,/).map((s) => s.trim()).filter(Boolean);
      return { methods: [...rt.methods], ...(paths.length ? { paths } : {}), ...(rt.caseInsensitive ? { caseInsensitive: true } : {}) };
    });
    const effects = effectsOf(r.cred, audience);
    if (effects) body.effects = effects;
    if (r.type === "http") return { http: { ...body, ...(r.allowCleartextCredential ? { allowCleartextCredential: true } : {}) } };
    return { https: body };
  });
  // routes: null is "any request"; send it absent, never as [] (which allows nothing).
  for (const r of rules) {
    const b = r.https || r.http;
    if (b && b.routes === null) delete b.routes;
  }
  return { apiVersion: API_VERSION, kind: "EgressPolicy", metadata: meta, spec: { sandboxSelector: selObject(f), enforcementMode: f.mode, rules } };
}

/** Where an invalid field belongs in the editor: "name", "sel", "r<i>" or "". */
export function fieldWhere(field: string): string {
  if (/^metadata\.name/.test(field) || field === "name") return "name";
  if (/sandboxSelector/.test(field)) return "sel";
  const m = field.match(/rules\[(\d+)\]/);
  if (m) return "r" + m[1];
  return "";
}

// ---------- Ingress ----------

export type FromKind = "creator" | "groups" | "emails" | "sandboxes" | "spiffeIDs";
export type FromForm = { kind: FromKind; v: string; custom?: LabelSelector };
export type IRuleForm = { ports: string; from: FromForm[] };
export type IngressForm = SelForm & { orig: Orig | null; ns: string; name: string; rules: IRuleForm[] };

export function ingressForm(p: IngressPolicy | null, ns: string): IngressForm {
  if (!p) return { orig: null, ns, name: "", sel: "profile", profile: "", rules: [{ ports: "", from: [{ kind: "creator", v: "" }] }] };
  return {
    orig: { ns: p.metadata.namespace, name: p.metadata.name, meta: p.metadata },
    ns: p.metadata.namespace, name: p.metadata.name, ...selForm(p.spec.sandboxSelector),
    rules: p.spec.rules.map((r) => ({
      ports: r.ports.join(", "),
      from: r.from.map((f): FromForm => {
        if (f.groups) return { kind: "groups", v: f.groups.join(", ") };
        if (f.emails) return { kind: "emails", v: f.emails.join(", ") };
        if (f.spiffeIDs) return { kind: "spiffeIDs", v: f.spiffeIDs.join(", ") };
        if (f.sandboxes) {
          const s = selForm(f.sandboxes);
          return s.sel === "custom" ? { kind: "sandboxes", v: "", custom: f.sandboxes } : { kind: "sandboxes", v: s.sel === "all" ? "*" : s.profile };
        }
        return { kind: "creator", v: "" };
      }),
    })),
  };
}

export function ingressObject(f: IngressForm): IngressPolicy {
  const meta: ObjectMeta = f.orig ? { ...f.orig.meta } : { name: f.name, namespace: f.ns };
  delete (meta as Partial<ObjectMeta>).creationTimestamp;
  return {
    apiVersion: API_VERSION, kind: "IngressPolicy", metadata: meta,
    spec: {
      sandboxSelector: selObject(f),
      rules: f.rules.map((r) => ({
        ports: nums(r.ports),
        from: r.from.map((x): CallerSelector => {
          switch (x.kind) {
            case "groups": return { groups: list(x.v) };
            case "emails": return { emails: list(x.v) };
            case "spiffeIDs": return { spiffeIDs: list(x.v) };
            case "sandboxes": return { sandboxes: x.custom ? x.custom : x.v === "*" || !x.v ? {} : { matchLabels: { [PROFILE]: x.v } } };
            default: return { creator: {} };
          }
        }),
      })),
    },
  };
}

export function callerKind(f: CallerSelector): FromKind {
  if (f.groups) return "groups";
  if (f.emails) return "emails";
  if (f.spiffeIDs) return "spiffeIDs";
  if (f.sandboxes) return "sandboxes";
  return "creator";
}
