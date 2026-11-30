import { api, errorText } from "../api/client";
import type { SandboxClass } from "../api/types";
import { useAsync, type Async } from "./hooks";

/** The variables boxe sets to its trust bundle in every Sandbox (internal/sandboxrender.TrustEnv). */
export const TRUST_ENV = ["SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO", "PIP_CERT",
  "AWS_CA_BUNDLE", "CARGO_HTTP_CAINFO", "DENO_CERT", "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH", "CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE"];

export const CLASS_LABEL = "boxe.dev/class";

/** "any", "default only", or the list. */
export function allowedText(c: SandboxClass): string {
  if (!c.allowedImages.length) return "default only";
  if (c.allowedImages.length === 1 && c.allowedImages[0] === "*") return "any";
  return c.allowedImages.join(", ");
}

export const anyImage = (c: SandboxClass) => c.allowedImages.length === 1 && c.allowedImages[0] === "*";
export const defaultOnly = (c: SandboxClass) => !c.allowedImages.length;

/**
 * Whether the class allows image, as boxe-controller decides it (D114): the
 * default, any image under ["*"], an exact repository, or a prefix ending
 * in "/". Literal strings, no normalisation. Only a hint: the server decides.
 */
export function imageAllowed(c: SandboxClass, image: string): boolean {
  if (!image || image === c.image || anyImage(c)) return true;
  const repo = image.replace(/@.*$/, "").replace(/:[^/:]*$/, "");
  return c.allowedImages.some((e) => (e.endsWith("/") ? image.startsWith(e) : repo === e));
}

/** Why a Sandbox may not set this variable, or "". */
export function envClash(c: SandboxClass | undefined, name: string): string {
  if (!name) return "";
  if (TRUST_ENV.includes(name)) return `${name} is set by boxe to its trust bundle; a Sandbox can't set it.`;
  if (c?.env.includes(name)) return `${name} is set by the class ${c.name}; a Sandbox's variables only add names.`;
  return "";
}

const LEVEL_TEXT: Record<string, string> = {
  NonRoot: "Runs as a non-root user with no capabilities and no privilege escalation.",
  Root: "Runs as root with the runtime's default capabilities. Not privileged.",
  Privileged: "Privileged inside its VM: every capability, its own devices, writable /sys and cgroups, no seccomp. Needed for Docker.",
};
/** "UID 1000, GID 1000" at level NonRoot (Q215), "root" otherwise. */
export const runsAs = (c: SandboxClass) => (c.level === "NonRoot" && c.runAsUser ? `UID ${c.runAsUser}, GID ${c.runAsGroup ?? c.runAsUser}` : "root");
export const levelText = (c: SandboxClass) => (c.level === "NonRoot" && c.runAsUser
  ? `Runs as ${runsAs(c)}, with no capabilities and no privilege escalation.`
  : LEVEL_TEXT[c.level] || c.level) + (c.addCapabilities.length ? ` Adds ${c.addCapabilities.join(", ")}.` : "");

export function LevelBadge({ c }: { c: SandboxClass }) {
  const cls = c.level === "Privileged" ? "lvl-privileged" : c.level === "Root" ? "lvl-root" : "";
  return (
    <span className={"tag " + cls} title={levelText(c)}>
      {c.level === "Privileged" && <svg viewBox="0 0 16 16" aria-hidden="true"><path d="M8 1.8 14.8 13.6H1.2Z" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinejoin="round" /><path d="M8 6v3.4" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" /><circle cx="8" cy="11.6" r=".9" fill="currentColor" /></svg>}
      {c.level}{c.addCapabilities.length ? ` +${c.addCapabilities.length}` : ""}
    </span>
  );
}

export function AcceptedTag({ c }: { c: SandboxClass }) {
  if (c.accepted === "True") return null;
  if (c.accepted === "False") return <span className="tag off" title={c.acceptedMessage}>Not accepted</span>;
  return <span className="tag" title="boxe-controller hasn't reported on this version of the class yet">Checking</span>;
}

export type ClassesByNs = { byNs: Record<string, SandboxClass[]>; warnings: string[] };

/**
 * The classes the user may use in each namespace. Which classes one may use
 * is answered per namespace (the use grant, D113), so "All teams" asks each.
 * A namespace that could not be asked is a warning; all of them failing is
 * an error.
 */
export function useClassesIn(namespaces: string[], opts?: { poll?: number }): Async<ClassesByNs> {
  return useAsync(async () => {
    const rs = await Promise.allSettled(namespaces.map((ns) => api.classes(ns)));
    const out: ClassesByNs = { byNs: {}, warnings: [] };
    const errs: string[] = [];
    rs.forEach((r, i) => {
      const ns = namespaces[i]!;
      if (r.status === "fulfilled") {
        out.byNs[ns] = r.value.classes || [];
        out.warnings.push(...(r.value.warnings || []).map((w) => (namespaces.length > 1 ? `${ns}: ${w}` : w)));
      } else errs.push((namespaces.length > 1 ? `${ns}: ` : "") + errorText(r.reason));
    });
    if (errs.length && errs.length === namespaces.length) throw new Error(errs.join("\n"));
    out.warnings.push(...errs);
    return out;
  }, [namespaces.join(",")], opts);
}
