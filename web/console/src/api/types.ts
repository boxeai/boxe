// Shapes of docs/dev/contracts/console-api.md. Kubernetes objects travel as their
// JSON, so EgressPolicy and IngressPolicy follow api/v1alpha1.

export type Ref = { namespace: string; name: string };
export type Permission = { allowed: boolean; reason?: string };

export type PolicyStatus = {
  name: string;
  mode?: "Enforce" | "Audit";
  accepted: "True" | "False" | "Unknown";
  reason?: string;
  message?: string;
  source: "status" | "computed";
  ports?: number[];
};

export type Can = {
  createSandbox: Permission;
  deleteSandbox: Permission;
  exec: Permission;
  writeEgressPolicy: Permission;
  writeIngressPolicy: Permission;
  readEvents: Permission;
};

export type Session = {
  user: { username: string; groups: string[] };
  context: string;
  server: string;
  version: string;
  trustDomain: string;
  ingressDomain: string;
  ingressAudience: string;
  namespaces: string[];
  can: Record<string, Can>;
  warnings: string[];
};

export type Health = {
  state: "ok" | "degraded" | "closed";
  items: { name: string; ok: boolean; detail: string }[];
};

export type AttentionKind = "policy-conflict" | "secret-not-enabled" | "secret-not-granted" | "secret-missing" | "no-egress" | "events-unavailable";

export type Overview = {
  running: number;
  other: number;
  requests: number;
  blocked: number;
  wouldBlock: number;
  since: string;
  policiesRejected: number;
  series: { t: string; allowed: number; blocked: number; wouldBlock: number }[];
  /** class for a boxe Sandbox, template for a claim written directly. */
  mostBlocked: { namespace: string; name: string; class?: string; template?: string; requests: number; blocked: number }[];
  attention: { kind: AttentionKind; title: string; detail: string; link?: string }[];
};

export type SandboxState = "Running" | "Starting" | "Problem";

export type SandboxRow = {
  namespace: string;
  name: string;
  /** A boxe Sandbox's SandboxClass (P8.4). */
  class?: string;
  /** A SandboxClaim written directly: the template of its warm pool. */
  template?: string;
  state: SandboxState;
  detail?: string;
  creator: string;
  createdAt: string;
  requests: number;
  blocked: number;
};

export type SandboxList = {
  items: SandboxRow[];
  total: number;
  counts: { all: number; Running: number; Starting: number; Problem: number };
  mine: number;
  everyone: number;
};

/** internal/sandboxcli.Summary, plus createdAt and ports. */
export type SandboxSummary = {
  /** "Sandbox" for a boxe Sandbox, "SandboxClaim" for a claim written directly. */
  kind?: "Sandbox" | "SandboxClaim" | string;
  name: string;
  namespace: string;
  /** A boxe Sandbox's SandboxClass. */
  class?: string;
  phase?: string;
  /** A direct claim's template; for a boxe Sandbox, the one boxe-controller rendered (boxe-<uid>). */
  template?: string;
  warmPool?: string;
  creator?: string;
  bound: boolean;
  state: string;
  /** The list's state for the same Sandbox (console API), when the server sends it. */
  rowState?: SandboxState;
  stateDetail?: string;
  sandbox?: string;
  pod?: string;
  podUID?: string;
  node?: string;
  podPhase?: string;
  spiffeID: string;
  certificate: { issued: boolean; known: boolean; serial?: string; notAfter?: string; recordedAt?: string };
  labels: Record<string, string> | null;
  egressPolicies: PolicyStatus[] | null;
  ingressPolicies: PolicyStatus[] | null;
  hostnames: { port: number; host: string; openedBy: string[] | null }[] | null;
  warnings: string[] | null;
  createdAt: string;
  ports: number[] | null;
};

export type WarmPool = { namespace: string; name: string; template: string; replicas: number; ready: number };

/** docs/dev/contracts/decision-event.md, as JSON. Unknown fields are ignored. */
export type DecisionEvent = {
  time: string;
  msg: string;
  schema: number;
  component: string;
  instance: string;
  stage: "connect" | "connection" | "request" | "dns" | "delivery" | "ingress" | string;
  decision: "allow" | "deny";
  reason: string;
  mode: "Audit" | "Enforce";
  would_deny?: boolean;
  sandbox?: { spiffe_id: string; namespace: string; name: string; sandbox_name?: string; sandbox_uid?: string; pod_uid?: string; claim_uid?: string };
  verdict?: string;
  policy?: { namespace: string; name: string; rejected?: boolean };
  rule?: { index: number; type: string; host?: string; from_index?: number; kind?: string };
  tunnel_id?: string;
  request_id?: string;
  destination?: { authority?: string; host?: string; port?: number; sni?: string; transport?: string };
  request?: { method?: string; path?: string; path_truncated?: boolean; query_present?: boolean; upgrade?: string };
  dns?: { qname?: string; qtype?: string; qclass?: string; transport?: string; rcode?: string };
  /** docs/dev/contracts/decision-event.md, Credentials (P5.9). URIs, never values. */
  credential?: {
    type: "replaceHeaders" | "resignAwsSigV4" | "sandboxToken" | string;
    headers?: Record<string, { credential_uri?: string; provider?: string; audience?: string; expiration_seconds?: number; injected?: boolean; cached?: boolean; failure?: string }>;
    credential_uri?: string;
    provider?: string;
    header?: string;
    audience?: string;
    injected?: boolean;
    cached?: boolean;
    failure?: string;
  };
  caller?: { kind?: string; spiffe_id?: string; username?: string; namespace?: string; sandbox_name?: string };
  node?: string;
  [k: string]: unknown;
};

/** `boxectl explain -o json` (internal/ctl explanation + decision). */
export type Explanation = {
  request: string;
  sandbox: { namespace: string; labels: Record<string, string> | null };
  asEnforce?: boolean;
  leg: string;
  host: string;
  port: number;
  path?: string;
  decision: "allow" | "deny" | "audit";
  verdict: string;
  reason: string;
  policy?: string;
  rule?: number;
  hostPattern?: string;
  template?: string;
  mode?: string;
  credential?: string;
  reasonText: string;
  ruleRef?: string;
  wouldDeny?: boolean;
  pathError?: string;
  credentialEffect?: string;
  selected: { policy: string; mode: string }[];
  rejected: { policy: string; reason: string; message: string }[];
  notes: string[];
};

// ---------- EgressPolicy (api/v1alpha1) ----------

export type ObjectMeta = {
  name: string;
  namespace: string;
  resourceVersion?: string;
  uid?: string;
  generation?: number;
  creationTimestamp?: string;
  labels?: Record<string, string>;
  annotations?: Record<string, string>;
};

export type LabelSelector = {
  matchLabels?: Record<string, string>;
  matchExpressions?: { key: string; operator: string; values?: string[] }[];
};

export type Route = { methods: string[]; paths?: string[]; caseInsensitive?: boolean };

/** A replaceHeaders entry: exactly one of credentialUri and sandboxJwt (P5.9, D92, D94). */
export type ReplaceHeader = { header: string; prefix?: string; credentialUri?: string; sandboxJwt?: { audiences: string[]; expirationSeconds: number } };

/** What the gateway does to the requests a rule allows: exactly one kind (D92). */
export type Effects = {
  replaceHeaders?: ReplaceHeader[];
  resignAwsSigV4?: { credentialUri: string; endpoint?: { region: string; service: string } };
  sandboxToken?: { audience: string };
};

export type HTTPSRule = { hosts: string[]; ports?: number[]; routes?: Route[] | null; effects?: Effects };
export type HTTPRule = HTTPSRule & { allowCleartextCredential?: boolean };
export type TLSPassthroughRule = { hosts: string[]; ports: number[] };

export type EgressRule = { https?: HTTPSRule; http?: HTTPRule; tlsPassthrough?: TLSPassthroughRule };

export type Condition = { type: string; status: "True" | "False" | "Unknown"; reason?: string; message?: string; observedGeneration?: number };

export type EgressPolicy = {
  apiVersion: string;
  kind: "EgressPolicy";
  metadata: ObjectMeta;
  spec: { sandboxSelector: LabelSelector; enforcementMode?: "Enforce" | "Audit"; rules: EgressRule[] };
  status?: { observedGeneration?: number; conditions?: Condition[] };
};

export type PolicyItem<T> = { object: T; status: PolicyStatus; selects: number };

// ---------- IngressPolicy ----------

export type CallerSelector = {
  creator?: Record<string, never>;
  groups?: string[];
  emails?: string[];
  spiffeIDs?: string[];
  sandboxes?: LabelSelector;
};

export type IngressPolicy = {
  apiVersion: string;
  kind: "IngressPolicy";
  metadata: ObjectMeta;
  spec: { sandboxSelector: LabelSelector; rules: { ports: number[]; from: CallerSelector[] }[] };
  status?: { observedGeneration?: number; conditions?: Condition[] };
};

export type CheckResult = {
  invalid: { field: string; message: string }[];
  findings: { code: string; severity: "error" | "warning" | "info"; message: string }[];
  yaml: string;
};

// ---------- SandboxClasses (P8.4) ----------

export type SecurityLevel = "NonRoot" | "Root" | "Privileged";

/** internal/sandboxcli.ClassSummary: what a Sandbox of the class gets, in one namespace. */
export type SandboxClass = {
  name: string;
  runtimeClassName: string;
  level: SecurityLevel | string;
  addCapabilities: string[];
  /** The default image. */
  image: string;
  /** ["*"] is any image; [] is the default image only. */
  allowedImages: string[];
  cpu: string;
  memory: string;
  maxCPU: string;
  maxMemory: string;
  /** The labels its Sandboxes' pods carry, boxe.dev/class included. */
  labels: Record<string, string>;
  /** At level NonRoot, the UID and GID agent code runs as (Q215); absent at the other levels. */
  runAsUser?: number;
  runAsGroup?: number;
  /** Names of the variables the class sets; a Sandbox may not set them again. */
  env: string[];
  disk?: string;
  accepted: "True" | "False" | "Unknown";
  acceptedMessage?: string;
  egressPolicies: PolicyStatus[];
  ingressPolicies: PolicyStatus[];
  warnings: string[];
};

/** GET /api/classes?namespace=: the classes the user may use there. */
export type ClassList = { namespace: string; canCreate?: boolean; classes: SandboxClass[]; warnings: string[] };

/** POST /api/sandboxes: internal/sandboxcli.CreateRequest. */
export type CreateSandbox = {
  namespace: string;
  name: string;
  className: string;
  image?: string;
  command?: string[];
  args?: string[];
  env?: { name: string; value: string }[];
  cpu?: string;
  memory?: string;
  /** The TCP ports the Sandbox declares (Q216); none: no port can be reached. */
  ports?: number[];
};


// ---------- Credentials ----------

export type SecretUse = {
  policy: string; rule: number; header: string; key: string; uri: string;
  /** Whether the grant table lets the policy's namespace read the Secret's (D91); absent when unreadable. */
  granted?: boolean;
};

export type Credentials = {
  /** Secrets named by boxe-secret://k8s.boxe.dev URIs, or labelled for boxe. */
  secrets: {
    namespace: string;
    name: string;
    /** False when the console cannot see Secrets in this namespace: exists and enabled are then unknown. */
    visible: boolean;
    exists: boolean;
    enabled: boolean;
    usedBy: SecretUse[] | null;
  }[];
  roles: { arn: string; namespace: string; usedBy: string[] | null; trustPolicy: string }[];
  /** URIs for any other provider, which the console cannot check. */
  others: { uri: string; provider: string; usedBy: string[] | null }[];
  /** The k8s provider's grant table, boxe-system/boxe-credprovider-k8s-grants. */
  grants: { readable: boolean; reason?: string; grants: Record<string, string[]> };
  issuer: string;
  audience: string;
};
