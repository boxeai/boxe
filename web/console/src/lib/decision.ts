// Plain language for decisions. Every decision comes from the server (a
// decision event, or `boxectl explain -o json` through /api/explain); this
// file only words them. Reason codes stay in the details.

import type { DecisionEvent, Explanation } from "../api/types";

export type Kind = "allow" | "deny" | "audit";

const isIP = (h?: string) => !!h && (/^\d+\.\d+\.\d+\.\d+$/.test(h) || h.includes(":") || h.startsWith("["));
const metadata = (h?: string) => !!h && h.startsWith("169.254.");
const lastSeg = (s?: string) => (s || "").split("/").pop() || "";

export function eventKind(e: DecisionEvent): Kind {
  if (e.decision !== "allow") return "deny";
  return e.would_deny ? "audit" : "allow";
}

export const isDNS = (e: DecisionEvent) => e.stage === "dns";
export const isIncoming = (e: DecisionEvent) => e.stage === "ingress" || e.stage === "delivery";

export function hostOf(e: DecisionEvent): string {
  return e.destination?.host || e.dns?.qname || e.destination?.sni || e.destination?.authority || "";
}

/** What the row shows on the left: method and target. */
export function requestParts(e: DecisionEvent): { verb: string; host: string; rest: string } {
  const d = e.destination || {};
  switch (e.stage) {
    case "dns": return { verb: "DNS", host: e.dns?.qname || d.host || "", rest: e.dns?.qtype && e.dns.qtype !== "A" ? " " + e.dns.qtype : "" };
    case "connect": return { verb: "CONNECT", host: d.authority || "", rest: "" };
    case "connection": return { verb: "TLS", host: (d.host || d.sni || d.authority || "") + (d.port && d.host ? ":" + d.port : ""), rest: "" };
    case "delivery": return { verb: "IN", host: "port " + (d.port ?? "?"), rest: "" };
    case "ingress": return { verb: "IN " + (e.request?.method || ""), host: d.host || "", rest: e.request?.path || "" };
    default: {
      const port = d.port && d.port !== (d.transport === "cleartext" ? 80 : 443) ? ":" + d.port : "";
      return { verb: e.request?.method || "?", host: (d.host || "") + port, rest: (e.request?.path || "") + (e.request?.query_present ? "?…" : "") };
    }
  }
}

/** The request as /api/explain takes it, or null when the event can't be explained. */
export function explainLine(e: DecisionEvent): string | null {
  const d = e.destination || {};
  if (e.stage === "request" && d.host && e.request?.method) {
    const scheme = d.transport === "cleartext" ? "http" : "https";
    const port = d.port && d.port !== (scheme === "https" ? 443 : 80) ? ":" + d.port : "";
    return `${e.request.method} ${scheme}://${d.host}${port}${e.request.path || "/"}`;
  }
  if (e.stage === "connection" && (d.host || d.sni)) return `TLS ${d.host || d.sni}:${d.port || 443}`;
  return null;
}

export function resultWord(e: DecisionEvent): string {
  if (e.stage === "dns") return e.decision === "allow" ? "Looked up" : "Lookup refused";
  if (isIncoming(e)) return e.decision === "allow" ? "Let in" : "Refused";
  const k = eventKind(e);
  return k === "deny" ? "Blocked" : k === "audit" ? "Would be blocked" : "Allowed";
}

const DENY: Record<string, (c: { pol: string; host: string; method: string; e?: DecisionEvent }) => string> = {
  route_not_matched: ({ pol, host, method }) => (method === "TRACE" || method === "CONNECT")
    ? `${method} is never sent to a host that gets a credential.`
    : `${pol || "Its policy"} allows ${host}, but not ${method || "this method"} on this path.`,
  path_not_canonical: () => "The path has an encoded slash or a dot segment that servers can read differently. boxe always blocks these.",
  not_covered: ({ host }) => isIP(host)
    ? `It dialled an IP address directly${metadata(host) ? " (the cloud metadata service)" : ""}. Policies only allow named hosts.`
    : `No policy lets this Sandbox reach ${host || "this host"}.`,
  policy_rejected: ({ host }) => `Two policies disagree about ${host || "this host"}, so both are switched off until someone fixes them.`,
  credential_refused: ({ e }) => {
    const f = credFailure(e);
    const why = f === "SECRET_NOT_ENABLED" ? " (its Secret isn't enabled for boxe)" : f === "NAMESPACE_NOT_GRANTED" ? " (this Sandbox's namespace isn't granted the Secret's)" : "";
    return `Allowed, but the credential isn't usable for this Sandbox${why}, so nothing was sent.`;
  },
  credential_provider_unknown: () => "Allowed, but the rule's credential URI names a provider this install doesn't have, so nothing was sent.",
  credential_unavailable: () => "Allowed, but boxe couldn't fetch the credential just now, so nothing was sent.",
  sigv4_invalid: () => "Allowed, but boxe can't re-sign this AWS request faithfully, so nothing was sent.",
  body_too_large: () => "Allowed, but the unsigned body is too large for boxe to sign, so nothing was sent.",
  no_egress_policy: () => "No Egress Policy selects this Sandbox, so it can't reach anything.",
  policy_unknown: () => "boxe can't tell which policy applies right now, so it blocks instead of guessing.",
  extproc_unavailable: () => "boxe's decision service didn't answer, so the request was blocked.",
  sni_missing: () => "The connection named no server, so boxe can't tell where it's going.",
  protocol_unsupported: () => "It was neither TLS nor HTTP, so boxe can't police it.",
  host_sni_mismatch: () => "The request named a different host from the one the connection was opened for.",
  request_malformed: () => "The request was malformed, so boxe never forwards it.",
  ingress_rate_limited: () => "This Sandbox opened too many new Sandbox addresses at once; try again in a few seconds.",
  ingress_host_invalid: () => "That isn't a valid Sandbox address.",
  ingress_token_required: () => "Sandbox addresses can only be called with a Sandbox Token.",
  ingress_unavailable: () => "The ingress gateway couldn't be reached for that Sandbox address.",
  connect_malformed: () => "The tunnel request was malformed.",
  certificate_invalid: () => "The certificate didn't verify, so the tunnel was refused.",
  identity_state_unknown: () => "boxe couldn't confirm which Sandbox this is, so it refused.",
  sandbox_not_found: () => "boxe found no such Sandbox.",
  sandbox_uid_mismatch: () => "The certificate names an earlier Sandbox with this name.",
  pod_not_found: () => "The Sandbox's VM is gone.",
  pod_uid_mismatch: () => "The certificate belongs to an earlier VM of this Sandbox.",
  pod_not_active: () => "The Sandbox isn't running.",
  sandbox_not_claimed: () => "This VM hasn't been claimed yet, so it has no identity and can't reach anything.",
  binding_ambiguous: () => "More than one VM claims to be this Sandbox, so boxe refuses all of them.",
  claim_mismatch: () => "The certificate names a different claim.",
  // ingress, where this Sandbox is the target
  no_ingress_policy: () => "No Ingress Policy selects this Sandbox, so nobody can reach it.",
  caller_not_allowed: () => "No Ingress Policy lets this caller reach that port.",
  ingress_policy_invalid: () => "No valid Ingress Policy lets this caller reach that port.",
  port_not_exposed: () => "The Sandbox doesn't serve that port.",
  sandbox_unreachable: () => "The Sandbox didn't answer on that port.",
  caller_unauthenticated: () => "The caller didn't say who it is.",
  login_required: () => "The caller was sent to sign in first.",
  login_callback: () => "Sign-in finished; the caller was sent back.",
  session_started: () => "Sign-in finished; the caller's session started.",
  login_failed: () => "Sign-in failed.",
  session_invalid: () => "The caller's session isn't valid for this address.",
  session_expired: () => "The caller's session expired.",
  person_token_invalid: () => "The caller's token didn't verify.",
  person_token_expired: () => "The caller's token expired.",
  person_token_wrong_audience: () => "The caller's token is for something else.",
  oidc_unavailable: () => "The organisation's login isn't available.",
  caller_ambiguous: () => "The caller presented more than one credential.",
  token_invalid: () => "The calling Sandbox's token didn't verify.",
  token_expired: () => "The calling Sandbox's token expired.",
  token_wrong_audience: () => "The calling Sandbox's token is for something else.",
  token_keys_unavailable: () => "boxe couldn't check Sandbox Tokens yet.",
  caller_sandbox_not_found: () => "The calling Sandbox no longer exists.",
  caller_sandbox_uid_mismatch: () => "The calling Sandbox was replaced by a new one with the same name.",
  caller_sandbox_no_identity: () => "The calling Sandbox isn't running.",
  host_unknown: () => "That isn't a Sandbox address.",
  delivery_malformed: () => "The delivery request was malformed.",
  pod_not_on_node: () => "The Sandbox isn't on that node.",
  sandbox_not_registered: () => "The Sandbox isn't registered on its node.",
};

/** One plain sentence for a decision event. */
export function whyEvent(e: DecisionEvent): string {
  const pol = e.policy?.name || "";
  const host = hostOf(e);
  const method = e.request?.method || "";
  if (e.stage === "dns") {
    if (e.decision === "allow") return "A policy covers this name, so the lookup was answered.";
    return ({
      policy_unknown: "Lookups fail while boxe can't trust its policies.",
      no_egress_policy: "No Egress Policy selects this Sandbox, so even lookups fail.",
      policy_rejected: "Two policies disagree about this name, so it isn't answered until someone fixes them.",
      query_refused: "boxe answers only ordinary lookups; this kind of query is refused.",
      query_malformed: "The query was malformed, so it was refused.",
    } as Record<string, string>)[e.reason] || "No policy covers this name, so the lookup got no answer.";
  }
  if (e.decision === "allow") {
    if (e.would_deny) return `${pol || "Its policy"} is in Audit and doesn't list this ${e.reason === "path_not_canonical" ? "path" : "request"}. It went through without credentials; enforced, it would be blocked.`;
    if (e.reason === "connect_accepted") return "The Sandbox's tunnel to boxe opened. What it carries is decided next.";
    if (e.stage === "ingress") return `Let in by ${pol || "an Ingress Policy"}: it admits this caller on the port.`;
    if (e.reason === "delivery_accepted") return "The node connected the caller to the Sandbox's port.";
    const by = pol ? `Allowed by ${pol}.` : "Allowed.";
    if (e.verdict === "Passthrough") return `Allowed by ${pol || "a policy"} as an encrypted connection boxe doesn't open.`;
    if (e.stage === "connection") return `${by} boxe opens the connection and decides each request in it.`;
    const c = e.credential;
    if (c?.type === "replaceHeaders") {
      const hs = Object.keys(c.headers || {});
      const done = hs.filter((h) => c.headers?.[h]?.injected);
      return done.length ? `${by} boxe added the ${done.join(", ")} credential${done.length > 1 ? "s" : ""}.` : `${by} It carried no ${hs.join(" or ")} placeholder, so boxe added nothing.`;
    }
    if (c?.type === "resignAwsSigV4") {
      const role = c.credential_uri?.match(/^boxe-secret:\/\/aws\.boxe\.dev\/role\/(.+)$/)?.[1];
      return role ? `${by} boxe signed it as the ${lastSeg(role)} role.` : `${by} boxe signed it with AWS keys from ${c.credential_uri || "a Secret"}.`;
    }
    if (c?.type === "sandboxToken") return `${by} boxe attached a token proving which Sandbox is calling.`;
    return by;
  }
  const f = DENY[e.reason];
  return f ? f({ pol, host, method, e }) : "Blocked.";
}

/** The failure that refused a credential: the effect's, or the first header's. */
function credFailure(e?: DecisionEvent): string | undefined {
  const c = e?.credential;
  return c?.failure || Object.values(c?.headers || {}).find((h) => h.failure)?.failure;
}

// ---------- explain ----------

/** The explain reasons (internal/policy) as decision-event reasons. */
const EXPLAIN_REASON: Record<string, string> = {
  Allowed: "rule_matched", NoPolicy: "no_egress_policy", NoMatchingRule: "not_covered", PolicyRejected: "policy_rejected",
  NoServerName: "sni_missing", InvalidHost: "invalid_host", InvalidInput: "invalid_input",
  NoMatchingRoute: "route_not_matched", PathNotCanonical: "path_not_canonical",
};
export const explainEventReason = (r: string) => EXPLAIN_REASON[r] || r;

export function explainKind(x: Explanation): Kind {
  return x.decision === "audit" || x.wouldDeny ? "audit" : x.decision === "allow" ? "allow" : "deny";
}

const methodOf = (req: string) => (req.trim().split(/\s+/)[0] || "").toUpperCase();
const polName = (p?: string) => lastSeg(p);

export function whyExplain(x: Explanation): string {
  const pol = polName(x.policy);
  const k = explainKind(x);
  if (k === "audit") return `${pol || "Its policy"} is in Audit and doesn't list this ${x.reason === "PathNotCanonical" ? "path" : "request"}. It would go through without credentials; enforced, it would be blocked.`;
  if (k === "allow") {
    if (x.verdict === "Passthrough") return `Allowed by ${pol} as an encrypted connection boxe doesn't open.`;
    if (methodOf(x.request) === "TLS") return `Allowed by ${pol}. boxe opens the connection and decides each request in it.`;
    // internal/ctl credentialText's wording.
    const c = x.credentialEffect || "";
    const hs = [...c.matchAll(/header (\S+) from /g)].map((m) => m[1]);
    if (c.startsWith("replaces ") && hs.length) return `Allowed by ${pol}. boxe adds the ${hs.join(", ")} credential${hs.length > 1 ? "s" : ""} when the request carries ${hs.length > 1 ? "them" : "it"}.`;
    const role = c.match(/aws\.boxe\.dev\/role\/(\S+)/)?.[1];
    if (c.startsWith("re-signs ")) return role ? `Allowed by ${pol}. boxe signs it as the ${lastSeg(role)} role.` : `Allowed by ${pol}. boxe signs it with the AWS keys its credential URI names.`;
    if (c.includes("Sandbox Token")) return `Allowed by ${pol}. boxe attaches a token proving which Sandbox is calling.`;
    return `Allowed by ${pol}.`;
  }
  switch (x.reason) {
    case "InvalidHost": return "The host is neither a valid name nor an IP address.";
    case "InvalidInput": return "boxe can't read that request.";
    case "NoServerName": return "It names no server or host, so boxe can't tell where it's going.";
  }
  const f = DENY[explainEventReason(x.reason)];
  return f ? f({ pol, host: x.host, method: methodOf(x.request) }) : x.reasonText || "Blocked.";
}

export type Step = { title: string; text: string; cls: "" | "stop" | "warn" | "skip" };

const cap = (s: string) => s.replace(/^\w/, (c) => c.toUpperCase());

/** "How boxe decided", from the explanation's own fields. */
export function explainSteps(x: Explanation): Step[] {
  const S: Step[] = [];
  const k = explainKind(x);
  const conn = methodOf(x.request) === "TLS";
  let stopped = false;
  const push = (title: string, text: string, cls: Step["cls"] = "") => {
    if (stopped) { S.push({ title, text: "Not reached.", cls: "skip" }); return; }
    S.push({ title, text, cls });
    if (cls === "stop") stopped = true;
  };

  // 1 which Sandbox, which policies
  if (!x.selected.length) push("Check which Sandbox it is", "No Egress Policy selects it, so it has no egress at all, DNS included.", "stop");
  else push("Check which Sandbox it is", "Selected by " + x.selected.map((s) => s.policy + (s.mode === "Audit" ? " (Audit)" : "")).join(", ") + "." +
    (x.rejected.length ? " Switched off: " + x.rejected.map((r) => `${r.policy} (${r.reason})`).join(", ") + "." : ""));

  // 2 the rule for the host
  if (["NoMatchingRule", "InvalidHost", "NoServerName", "InvalidInput"].includes(x.reason)) {
    push("Find the policy rule for the host", isIP(x.host)
      ? `Rules name hostnames. The gateway never dials an address the Guest supplied, so ${x.host} matches nothing.`
      : cap(x.reasonText || "no rule covers the host") + ` (${x.host}:${x.port}, ${x.leg === "tls" ? "TLS" : "cleartext"}).`, "stop");
  } else if (x.reason === "PolicyRejected") {
    push("Find the policy rule for the host", `Only rejected policies cover ${x.host}. A rejected policy fails closed and keeps denying its hosts.`, "stop");
  } else if (x.hostPattern) {
    const how = x.verdict === "Passthrough" ? "Passed through unopened: no inspection, no credential." : x.leg === "tls" ? "TLS is terminated and each request is matched." : "Cleartext HTTP, matched request by request.";
    push("Find the policy rule for the host", `${x.hostPattern} in ${x.policy} rule ${x.rule ?? "?"}${x.mode === "Audit" ? ", in Audit" : ""}. ${how}`);
  } else push("Find the policy rule for the host", cap(x.reasonText) + ".");

  // 3 method and path
  if (conn || x.verdict === "Passthrough") push("Check the method and path", conn && x.verdict !== "Passthrough" ? "Not decided per connection: each request in it is decided by its routes." : "Not decided per request. The connection is the decision.", stopped ? "" : "skip");
  else if (x.reason === "NoMatchingRoute" || x.reason === "PathNotCanonical") {
    const t = cap(x.reasonText) + "." + (x.pathError ? " " + cap(x.pathError) + "." : "");
    push("Check the method and path", k === "audit" ? t + " Audit forwards it and records it as would be blocked." : t, k === "audit" ? "warn" : "stop");
  } else push("Check the method and path", x.template ? `Matched the route ${x.template}.` : "The rule has no routes: any method and path.");

  // 4 credential
  if (k === "audit") push("Add the credential", "No credential on a would-deny request.", "warn");
  else if (x.credentialEffect) {
    push("Add the credential", `The gateway ${x.credentialEffect}, replacing the Guest's placeholder. The value never enters the VM or the logs.`);
  }
  else if (x.verdict === "Passthrough" || conn) push("Add the credential", "Nothing to inject on a connection.");
  else push("Add the credential", "This rule adds no credential. Headers pass as sent.");

  // 5 connect
  push("Connect to the real host", k === "deny" ? "Not reached." : `The gateway resolves ${x.host} itself and dials it. It never connects to the address the Guest supplied.`, k === "deny" && !stopped ? "skip" : "");
  return S;
}

export const verdictWord = (k: Kind) => (k === "deny" ? "Blocked" : k === "audit" ? "Would be blocked" : "Allowed");
