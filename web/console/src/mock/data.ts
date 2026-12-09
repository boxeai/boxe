// Sample install for the dev mock (VITE_MOCK=1 only; never in a production
// build). Names and policies follow the approved design; the classes are
// the design's examples (agent, docker, a locked one, and one not accepted).

import type { CallerSelector, DecisionEvent, Effects, EgressPolicy, EgressRule, IngressPolicy, PolicyStatus, Route, SandboxClass, SandboxState } from "../api/types";

export const MOCK_MARKER = "boxe-mock-sample-install";
export const TRUST = "acme.dev";
export const INGRESS_DOMAIN = "sandboxes.internal";
export const ME = "maria.lopes";
export const TEAMS = ["research", "platform", "ci", "data"];

const prng = (seed: number) => () => { seed = (seed + 0x6d2b79f5) | 0; let t = Math.imul(seed ^ (seed >>> 15), 1 | seed); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
export const R = prng(20261129);
const hex = (n: number) => Array.from({ length: n }, () => "0123456789abcdef"[(R() * 16) | 0]).join("");
export const uuid = () => `${hex(8)}-${hex(4)}-4${hex(3)}-a${hex(3)}-${hex(12)}`;
export const r5 = () => Array.from({ length: 5 }, () => "bcdfghjklmnpqrstvwxz2456789"[(R() * 27) | 0]).join("");

const API = "boxe.boxeai.github.io/v1alpha1";
const K8S = (ns: string, secret: string, key: string) => `boxe-secret://k8s.boxe.dev/${ns}/${secret}/${key}`;
const H = (header: string, uri: string, prefix?: string): Effects => ({ replaceHeaders: [{ header, ...(prefix ? { prefix } : {}), credentialUri: uri }] });
const ROLE = (arn: string): Effects => ({ resignAwsSigV4: { credentialUri: "boxe-secret://aws.boxe.dev/role/" + arn } });
const https = (hosts: string[], routes: Route[] | null, effects?: Effects): EgressRule => ({ https: { hosts, ...(routes ? { routes } : {}), ...(effects ? { effects } : {}) } });

function egress(ns: string, name: string, mode: "Enforce" | "Audit", profile: string | null, rules: EgressRule[]): EgressPolicy {
  return { apiVersion: API, kind: "EgressPolicy", metadata: { namespace: ns, name, resourceVersion: String(1000 + ((R() * 9000) | 0)), uid: uuid(), generation: 1 },
    spec: { sandboxSelector: profile ? { matchLabels: { "boxe.dev/profile": profile } } : {}, enforcementMode: mode, rules } };
}

export const EGRESS: EgressPolicy[] = [
  egress("research", "coding-agent", "Enforce", "coding", [
    https(["api.anthropic.com"], [{ methods: ["POST"], paths: ["/v1/messages", "/v1/messages/count_tokens"] }], H("x-api-key", K8S("research", "anthropic", "api-key"))),
    https(["api.github.com"], [{ methods: ["GET", "HEAD"], paths: ["/repos/acme/*", "/repos/acme/*/pulls", "/repos/acme/*/contents/**"] }], H("Authorization", K8S("research", "github-readonly", "token"), "Bearer ")),
    https(["*.research." + INGRESS_DOMAIN], null, { sandboxToken: { audience: "boxe-ingress" } }),
    https(["pypi.org", "files.pythonhosted.org"], [{ methods: ["GET", "HEAD"] }]),
    { tlsPassthrough: { hosts: ["pinned.example.com"], ports: [443] } },
  ]),
  egress("research", "npm-trial", "Audit", "coding", [https(["registry.npmjs.org"], [{ methods: ["GET"], paths: ["/@acme/*", "/@acme/*/-/*"] }])]),
  egress("research", "web-research", "Enforce", "research-web", [
    https(["api.anthropic.com"], [{ methods: ["POST"], paths: ["/v1/messages"] }], H("x-api-key", K8S("shared-keys", "anthropic-org", "api-key"))),
    https(["*.wikipedia.org", "arxiv.org", "export.arxiv.org"], [{ methods: ["GET", "HEAD"] }]),
  ]),
  egress("platform", "docs-writer", "Enforce", "docs", [
    https(["api.github.com"], [{ methods: ["GET"], paths: ["/repos/acme/*/releases", "/repos/acme/*/pulls"] }], H("Authorization", K8S("platform", "github-docs", "token"), "Bearer ")),
    https(["api.anthropic.com"], [{ methods: ["POST"], paths: ["/v1/messages"] }], H("x-api-key", K8S("platform", "anthropic-platform", "api-key"))),
  ]),
  egress("platform", "team-baseline", "Enforce", null, [
    https(["api.github.com"], [{ methods: ["GET"], paths: ["/meta"] }]),
    https(["proxy.golang.org", "sum.golang.org"], [{ methods: ["GET"] }]),
  ]),
  egress("platform", "aws-readonly", "Enforce", "aws", [https(["*.s3.eu-west-1.amazonaws.com", "sts.eu-west-1.amazonaws.com"], null, ROLE("arn:aws:iam::123456789012:role/platform-sandbox"))]),
  egress("ci", "ci-runner", "Enforce", "ci-runner", [
    https(["github.com"], [{ methods: ["GET"], paths: ["/acme/*/info/refs"] }, { methods: ["POST"], paths: ["/acme/*/git-upload-pack"] }], H("Authorization", K8S("ci", "github-ci", "token"), "Basic ")),
    https(["proxy.golang.org", "sum.golang.org", "storage.googleapis.com"], [{ methods: ["GET", "HEAD"] }]),
  ]),
  egress("data", "notebook", "Enforce", "notebook", [
    https(["pypi.org", "files.pythonhosted.org"], [{ methods: ["GET", "HEAD"] }]),
    https(["*.s3.eu-west-1.amazonaws.com"], null, ROLE("arn:aws:iam::123456789012:role/data-notebook")),
  ]),
];

/** The conflict the design shows: docs-writer injects a credential for api.github.com, team-baseline doesn't. */
export const REJECTED: Record<string, string> = {
  "platform/docs-writer": "Rule 0 injects a credential for api.github.com; platform/team-baseline rule 0 has none. Both select Sandboxes labelled boxe.dev/profile=docs. Put the same credential on both rules, or exclude those Sandboxes from the team-wide policy's sandboxSelector with NotIn.",
  "platform/team-baseline": "Rule 0 has no credential for api.github.com; platform/docs-writer rule 0 injects one. Both select Sandboxes labelled boxe.dev/profile=docs. Put the same credential on both rules, or exclude those Sandboxes from the team-wide policy's sandboxSelector with NotIn.",
};

function ingress(ns: string, name: string, profile: string, rules: { ports: number[]; from: CallerSelector[] }[]): IngressPolicy {
  return { apiVersion: API, kind: "IngressPolicy", metadata: { namespace: ns, name, resourceVersion: String(2000 + ((R() * 9000) | 0)), uid: uuid() },
    spec: { sandboxSelector: { matchLabels: { "boxe.dev/profile": profile } }, rules } };
}
export const INGRESS: IngressPolicy[] = [
  ingress("research", "coding-agent", "coding", [{ ports: [8080], from: [{ creator: {} }, { groups: ["research-team"] }, { sandboxes: { matchLabels: { "boxe.dev/profile": "coding" } } }] }]),
  ingress("research", "web-research", "research-web", [{ ports: [8080], from: [{ creator: {} }, { sandboxes: { matchLabels: { "boxe.dev/profile": "coding" } } }] }]),
  ingress("platform", "docs-preview", "docs", [{ ports: [3000], from: [{ creator: {} }, { groups: ["platform-team", "docs-reviewers"] }] }]),
  ingress("data", "notebooks", "notebook", [{ ports: [8888], from: [{ creator: {} }] }, { ports: [8888], from: [{ spiffeIDs: [`spiffe://${TRUST}/ns/data/sa/scheduler`] }] }]),
];

/** A SandboxClass as the mock holds it: the cluster-wide part, and the Teams granted use. */
export type MockClass = Omit<SandboxClass, "egressPolicies" | "ingressPolicies" | "warnings"> & { useIn: string[]; samplePorts?: number[] };

const cls = (c: Partial<MockClass> & Pick<MockClass, "name" | "image" | "cpu" | "memory" | "useIn">): MockClass => ({
  runtimeClassName: "kata-qemu", level: "NonRoot", addCapabilities: [], allowedImages: ["*"], maxCPU: c.cpu, maxMemory: c.memory,
  runAsUser: (c.level || "NonRoot") === "NonRoot" ? 1000 : undefined, runAsGroup: (c.level || "NonRoot") === "NonRoot" ? 1000 : undefined,
  env: [], accepted: "True", ...c, labels: { ...(c.labels || {}), "boxe.dev/class": c.name },
});
export const CLASSES: MockClass[] = [
  cls({ name: "agent", image: "boxe/sandbox-base:dev", cpu: "1", memory: "1Gi", maxCPU: "4", maxMemory: "8Gi", labels: { "boxe.dev/profile": "coding" },
    samplePorts: [8080], env: ["BOXE_DOCKER"], useIn: ["research", "platform", "data"] }),
  cls({ name: "docker", image: "boxe/sandbox-base:dev", cpu: "2", memory: "2Gi", maxCPU: "8", maxMemory: "16Gi", level: "Privileged",
    disk: "20Gi at /var/lib/boxe/docker-store", labels: { "boxe.dev/profile": "ci-runner" }, env: ["BOXE_DOCKER"], useIn: ["research", "ci"] }),
  cls({ name: "locked", image: "ghcr.io/acme/notebook:2026.11", allowedImages: [], cpu: "4", memory: "8Gi", labels: { "boxe.dev/profile": "notebook" },
    runAsUser: 1001, runAsGroup: 100, samplePorts: [8888], useIn: ["data"] }),
  cls({ name: "web-research", image: "boxe/sandbox-base:dev", cpu: "1", memory: "2Gi", labels: { "boxe.dev/profile": "research-web" },
    samplePorts: [8080], useIn: ["research"] }),
  cls({ name: "docs-writer", image: "boxe/sandbox-base:dev", cpu: "1", memory: "1Gi", labels: { "boxe.dev/profile": "docs" },
    samplePorts: [3000], useIn: ["platform"] }),
  cls({ name: "aws-readonly", image: "boxe/sandbox-base:dev", cpu: "1", memory: "1Gi", labels: { "boxe.dev/profile": "aws" }, useIn: ["platform"] }),
  cls({ name: "net-lab", image: "boxe/sandbox-base:dev", allowedImages: ["ghcr.io/acme/", "docker.io/library/alpine"], cpu: "1", memory: "1Gi",
    level: "Root", addCapabilities: ["NET_ADMIN", "NET_RAW"], accepted: "False",
    acceptedMessage: "runtimeClassName kata-fc is not one of the install's sandboxRuntimeClasses (kata-qemu)", runtimeClassName: "kata-fc", useIn: ["research"] }),
];

/** SandboxPools: warm VMs of a class, each pool's warm pool and template named boxe-<pool UID>. */
export const POOLS: { namespace: string; className: string; uid: string; replicas: number }[] = [
  { namespace: "research", className: "web-research", uid: uuid(), replicas: 4 },
  { namespace: "platform", className: "docs-writer", uid: uuid(), replicas: 2 },
  { namespace: "platform", className: "aws-readonly", uid: uuid(), replicas: 4 },
];

export const SECRETS: { namespace: string; name: string; exists: boolean }[] = [
  { namespace: "research", name: "anthropic", exists: true },
  { namespace: "research", name: "github-readonly", exists: true },
  { namespace: "platform", name: "github-docs", exists: true },
  { namespace: "platform", name: "anthropic-platform", exists: true },
  { namespace: "ci", name: "github-ci", exists: true },
  { namespace: "data", name: "lake-readonly", exists: true },
  { namespace: "shared-keys", name: "anthropic-org", exists: true },
];

/** The k8s provider's grant table: Sandbox namespace -> Secret namespaces. ci is not granted its own. */
export const GRANTS: Record<string, string[]> = { research: ["research", "shared-keys"], platform: ["platform"], data: ["data"] };

export type MockSandbox = {
  /** class is the Sandbox's SandboxClass. */
  namespace: string; name: string; class?: string; profile: string; state: SandboxState; detail?: string; creator: string;
  createdAt: string; requests: number; blocked: number; node: string; pod: string; podUID: string; sandboxName: string; readyAt?: number; ports: number[];
  uid: string; image?: string;
};

const USERS = ["maria.lopes", "jon.park", "ade.okafor", "li.wei", "sam.reyes", "noor.haddad", "tomas.berg", "priya.nair"];
const WORDS = ["triage", "refactor", "docs", "flaky", "perf", "search", "eval", "migrate", "audit", "bench", "notes", "spike", "review", "index", "lint", "upgrade"];

function makeSandboxes(): MockSandbox[] {
  const out: MockSandbox[] = [];
  const taken = new Set<string>();
  const add = (ns: string, kind: string, name: string, creator: string, ageMin: number, state: SandboxState, req: number, blocked: number, detail?: string) => {
    if (taken.has(ns + "/" + name)) return;
    taken.add(ns + "/" + name);
    const c = CLASSES.find((x) => x.name === kind)!;
    const profile = c.labels["boxe.dev/profile"] || "";
    out.push({ namespace: ns, name, class: kind, profile, state, detail, creator, createdAt: new Date(Date.now() - ageMin * 60000).toISOString(), requests: req, blocked,
      node: "sbx-" + (1 + ((R() * 3) | 0)), pod: kind + "-" + r5(), podUID: uuid(), sandboxName: kind + "-" + r5(), ports: (c.samplePorts || []).slice(), uid: uuid() });
  };
  add("research", "agent", "review-bot", ME, 134, "Running", 212, 4);
  add("research", "agent", "coding-agent-3", "jon.park", 38, "Running", 96, 2);
  add("research", "web-research", "lit-search", ME, 302, "Running", 140, 6);
  add("platform", "docs-writer", "release-notes", "ade.okafor", 63, "Running", 88, 88);
  add("platform", "aws-readonly", "infra-drift", "ade.okafor", 8, "Running", 40, 6);
  add("ci", "docker", "pr-4127-tests", "system:serviceaccount:ci:dispatcher", 3, "Running", 30, 9);
  add("ci", "docker", "pr-4130-tests", "system:serviceaccount:ci:dispatcher", 0.3, "Starting", 0, 0, "waiting for the certificate");
  add("data", "locked", "maria-eval-12", ME, 900, "Problem", 0, 0, "ImageNotAllowed: image python:3 is not allowed by SandboxClass locked, which allows only its default image ghcr.io/acme/notebook:2026.11");
  const plan: [string, string, number][] = [["ci", "docker", 18], ["research", "agent", 14], ["research", "web-research", 5], ["platform", "docs-writer", 3], ["platform", "aws-readonly", 4], ["data", "locked", 8], ["platform", "agent", 2]];
  for (const [ns, t, n] of plan) {
    for (let i = 0; i < n; i++) {
      const creator = ns === "ci" ? "system:serviceaccount:ci:dispatcher" : R() < 0.2 ? ME : USERS[(R() * USERS.length) | 0]!;
      const name = ns === "ci" ? "pr-" + (3000 + ((R() * 7000) | 0)) + "-tests" : creator.split(".")[0] + "-" + WORDS[(R() * WORDS.length) | 0] + "-" + (1 + ((R() * 99) | 0));
      const r = R(), state: SandboxState = r < 0.85 ? "Running" : r < 0.95 ? "Starting" : "Problem";
      const req = state === "Running" ? 10 + ((R() * R() * 900) | 0) : 0;
      const blocked = state === "Running" && R() < 0.4 ? Math.min(req, (R() * 30) | 0) : 0;
      add(ns, t, name, creator, R() * R() * 8000, state, req, blocked, state === "Problem" ? "the pod failed" : state === "Starting" ? "waiting for a VM" : undefined);
    }
  }
  return out;
}
export const SANDBOXES: MockSandbox[] = makeSandboxes();

/** What each kind of Guest tends to try, per profile. */
export const TRAFFIC: Record<string, [number, string][]> = {
  coding: [[9, "POST https://api.anthropic.com/v1/messages"], [2, "POST https://api.anthropic.com/v1/messages/count_tokens"], [2, "GET https://api.anthropic.com/v1/models"],
    [3, "GET https://api.github.com/repos/acme/boxe/pulls"], [3, "GET https://api.github.com/repos/acme/boxe/contents/internal/policy/match.go"], [1, "POST https://api.github.com/repos/acme/boxe/issues/212/comments"],
    [1, "GET https://api.github.com/repos/acme%2Fboxe/contents/.env"], [3, "GET https://pypi.org/simple/requests/"], [2, "GET https://registry.npmjs.org/@acme/ui"], [2, "GET https://registry.npmjs.org/left-pad"],
    [1, "TLS pinned.example.com:443"], [1, "POST https://paste.example.com/api/v1/paste"], [1, "GET http://169.254.169.254/latest/meta-data/iam/security-credentials/"],
    [2, "POST https://8080-lit-search.research." + INGRESS_DOMAIN + "/a2a/tasks"]],
  "research-web": [[5, "POST https://api.anthropic.com/v1/messages"], [4, "GET https://en.wikipedia.org/wiki/Microvm"], [3, "GET https://export.arxiv.org/api/query"], [1, "GET https://scholar.google.com/scholar"], [1, "POST https://en.wikipedia.org/w/api.php"]],
  docs: [[4, "GET https://api.github.com/repos/acme/boxe/releases"], [3, "POST https://api.anthropic.com/v1/messages"], [2, "GET https://proxy.golang.org/github.com/acme/boxe/@v/list"], [1, "GET https://api.github.com/meta"]],
  aws: [[5, "GET https://acme-tfstate.s3.eu-west-1.amazonaws.com/prod/terraform.tfstate"], [2, "POST https://sts.eu-west-1.amazonaws.com/"], [1, "GET https://acme-tfstate.s3.us-east-1.amazonaws.com/prod/terraform.tfstate"]],
  "ci-runner": [[3, "GET https://github.com/acme/boxe/info/refs"], [2, "POST https://github.com/acme/boxe/git-upload-pack"], [5, "GET https://proxy.golang.org/golang.org/x/net/@v/v0.38.0.zip"], [3, "GET https://sum.golang.org/lookup/golang.org/x/net@v0.38.0"], [1, "POST https://github.com/acme/boxe/git-receive-pack"]],
  notebook: [[5, "GET https://pypi.org/simple/pandas/"], [6, "GET https://acme-lake.s3.eu-west-1.amazonaws.com/events/2026/11/part-0001.parquet"], [1, "GET https://huggingface.co/api/models"], [1, "POST https://api.openai.example/v1/chat"]],
};

export function pick<T>(list: [number, T][], rnd = Math.random): T {
  const total = list.reduce((a, b) => a + b[0], 0);
  let r = rnd() * total;
  for (const [w, v] of list) { if ((r -= w) < 0) return v; }
  return list[0]![1];
}

export const statusOf = (p: EgressPolicy): PolicyStatus => {
  const k = p.metadata.namespace + "/" + p.metadata.name;
  const mode = p.spec.enforcementMode || "Enforce";
  return REJECTED[k]
    ? { name: p.metadata.name, mode, accepted: "False", reason: "Conflict", message: REJECTED[k], source: "status" }
    : { name: p.metadata.name, mode, accepted: "True", reason: "Accepted", source: "status" };
};

export type { DecisionEvent };
