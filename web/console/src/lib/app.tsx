import { createContext, useContext } from "react";
import type { Can, Permission, Session } from "../api/types";

export type AppCtx = {
  session: Session;
  /** The Team switcher: "" is every Team in the session. */
  team: string;
  setTeam: (t: string) => void;
  toast: (msg: string) => void;
};

export const App = createContext<AppCtx | null>(null);

export function useApp(): AppCtx {
  const c = useContext(App);
  if (!c) throw new Error("useApp outside the app");
  return c;
}

const fallbackReason: Record<keyof Can, (ns: string) => string> = {
  createSandbox: (ns) => `You don't have permission to create Sandboxes in ${ns}.`,
  deleteSandbox: (ns) => `You can't delete Sandboxes in ${ns}.`,
  exec: (ns) => `You can't open a shell in Sandboxes in ${ns}.`,
  writeEgressPolicy: (ns) => `You can't write Egress Policies in ${ns}.`,
  writeIngressPolicy: (ns) => `You can't write Ingress Policies in ${ns}.`,
  writeTemplate: (ns) => `You can't write templates in ${ns}.`,
  readEvents: () => "You can't read boxe's decision logs, so activity is unavailable.",
};

/** What a SelfSubjectAccessReview said. Unknown means refused (fail closed). */
export function perm(session: Session, ns: string, what: keyof Can): Permission & { text: string } {
  const p = session.can[ns]?.[what];
  if (p?.allowed) return { allowed: true, text: "" };
  const text = p?.reason ? reasonSentence(p.reason, ns, what) : fallbackReason[what](ns);
  return { allowed: false, reason: p?.reason, text };
}

function reasonSentence(reason: string, ns: string, what: keyof Can): string {
  // A reason from the API server is often terse ("RBAC: forbidden"); keep the plain sentence first.
  return fallbackReason[what](ns) + " " + reason.replace(/^\w/, (c) => c.toUpperCase()).replace(/([^.])$/, "$1.");
}

/** Shared between pages: what "New Sandbox" and "Test a request" start with. */
export const prefill: { newTemplate?: string; testAs?: string; testLine?: string; listTemplate?: string; listPreset?: "Running" | "blocked"; policyProfile?: { ns: string; profile: string } } = {};
