import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, errorText } from "./api/client";
import type { Session } from "./api/types";
import { App as AppContext, type AppCtx } from "./lib/app";
import { useRoute, type Route } from "./lib/route";
import { Shell, type Crumb } from "./Shell";
import { Overview } from "./pages/Overview";
import { Sandboxes } from "./pages/Sandboxes";
import { SandboxPage } from "./pages/Sandbox";
import { NewSandbox } from "./pages/NewSandbox";
import { Templates } from "./pages/Templates";
import { TemplateEditor } from "./pages/TemplateEditor";
import { Policies } from "./pages/Policies";
import { PolicyEditor } from "./pages/PolicyEditor";
import { IngressPolicies } from "./pages/Ingress";
import { IngressEditor } from "./pages/IngressEditor";
import { CredentialsPage } from "./pages/Credentials";
import { TestRequest } from "./pages/TestRequest";

const TEAM_KEY = "boxe-console.team";

function readTeam(): string {
  try { return localStorage.getItem(TEAM_KEY) || ""; } catch { return ""; }
}

function crumbsFor(r: Route, team: string): Crumb[] {
  const t: Crumb = [team || "All teams"];
  switch (r.page) {
    case "sandboxes": return [t, ["Sandboxes"]];
    case "sandbox": return [[r.ns], ["Sandboxes", "#sandboxes"], [r.name]];
    case "new": return [t, ["Sandboxes", "#sandboxes"], ["New"]];
    case "templates": return [t, ["Templates"]];
    case "template-edit": return [[r.ns || team || "All teams"], ["Templates", "#templates"], [r.name || "New"]];
    case "policies": return [t, ["Egress Policies"]];
    case "policy-edit": return [[r.ns || team || "All teams"], ["Egress Policies", "#policies"], [r.name || "New"]];
    case "ingress": return [t, ["Ingress Policies"]];
    case "ingress-edit": return [[r.ns || team || "All teams"], ["Ingress Policies", "#ingress"], [r.name || "New"]];
    case "credentials": return [t, ["Credentials"]];
    case "test": return [t, ["Test a request"]];
    default: return [t, ["Overview"]];
  }
}

function Page({ r }: { r: Route }) {
  switch (r.page) {
    case "sandboxes": return <Sandboxes />;
    case "sandbox": return <SandboxPage key={r.ns + "/" + r.name} ns={r.ns} name={r.name} />;
    case "new": return <NewSandbox />;
    case "templates": return <Templates key={r.sel ? r.sel.ns + "/" + r.sel.name : ""} sel={r.sel} />;
    case "template-edit": return <TemplateEditor key={(r.ns || "") + "/" + (r.name || "")} ns={r.ns} name={r.name} />;
    case "policies": return <Policies sel={r.sel} />;
    case "policy-edit": return <PolicyEditor key={(r.ns || "") + "/" + (r.name || "")} ns={r.ns} name={r.name} />;
    case "ingress": return <IngressPolicies />;
    case "ingress-edit": return <IngressEditor key={(r.ns || "") + "/" + (r.name || "")} ns={r.ns} name={r.name} />;
    case "credentials": return <CredentialsPage />;
    case "test": return <TestRequest />;
    default: return <Overview />;
  }
}

export function App() {
  const [route] = useRoute();
  const [session, setSession] = useState<Session>();
  const [error, setError] = useState<string>();
  const [team, setTeamState] = useState(readTeam);
  const [toastMsg, setToastMsg] = useState<string>();
  const toastTimer = useRef<number>();

  useEffect(() => {
    api.session().then(setSession, (e) => setError(errorText(e)));
  }, []);

  const toast = useCallback((m: string) => {
    setToastMsg(m);
    clearTimeout(toastTimer.current);
    toastTimer.current = window.setTimeout(() => setToastMsg(undefined), 2200);
  }, []);

  const setTeam = useCallback((t: string) => {
    setTeamState(t);
    try { localStorage.setItem(TEAM_KEY, t); } catch { /* per-viewer convenience only */ }
  }, []);

  // A remembered Team the session can no longer list falls back to every Team.
  const effTeam = session && team && !session.namespaces.includes(team) ? "" : team;

  const ctx = useMemo<AppCtx | null>(() => (session ? { session, team: effTeam, setTeam, toast } : null), [session, effTeam, setTeam, toast]);

  if (error) {
    return (
      <main style={{ maxWidth: 640, margin: "10vh auto", padding: "0 16px" }}>
        <div className="note bad" role="alert"><b>The console can't start</b><span>{error}</span></div>
      </main>
    );
  }
  if (!ctx) return <div className="empty" role="status" style={{ marginTop: "20vh" }}>Loading the console…</div>;

  return (
    <AppContext.Provider value={ctx}>
      <Shell route={route} crumbs={crumbsFor(route, effTeam)}>
        <Page r={route} />
      </Shell>
      <div className="toast" role="status" aria-live="polite" hidden={!toastMsg}>{toastMsg}</div>
    </AppContext.Provider>
  );
}
