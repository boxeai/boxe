import { useEffect, useRef, useState, type ReactNode } from "react";
import { api } from "./api/client";
import { useApp } from "./lib/app";
import { useAsync } from "./lib/hooks";
import type { Route } from "./lib/route";
import logo from "./logo.svg";

const THEME_KEY = "boxe-console.theme";
type ThemeMode = "light" | "dark";

function initialTheme(): ThemeMode {
  try {
    const saved = localStorage.getItem(THEME_KEY);
    if (saved === "light" || saved === "dark") return saved;
  } catch { /* ignore */ }
  const attr = document.documentElement.dataset.theme;
  if (attr === "light" || attr === "dark") return attr;
  if (typeof window !== "undefined" && typeof window.matchMedia === "function" && window.matchMedia("(prefers-color-scheme: dark)").matches) {
    return "dark";
  }
  return "light";
}

const I = {
  overview: <svg viewBox="0 0 16 16" aria-hidden="true"><rect x="1.5" y="1.5" width="5.5" height="5.5" fill="none" stroke="currentColor" strokeWidth="1.5" /><rect x="9" y="1.5" width="5.5" height="5.5" fill="none" stroke="currentColor" strokeWidth="1.5" /><rect x="1.5" y="9" width="5.5" height="5.5" fill="none" stroke="currentColor" strokeWidth="1.5" /><rect x="9" y="9" width="5.5" height="5.5" fill="none" stroke="currentColor" strokeWidth="1.5" /></svg>,
  sandboxes: <svg viewBox="0 0 16 16" aria-hidden="true"><path d="M2 5.5 8 2l6 3.5v5L8 14l-6-3.5z M2 5.5 8 9l6-3.5 M8 9v5" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinejoin="round" /></svg>,
  classes: <svg viewBox="0 0 16 16" aria-hidden="true"><rect x="2" y="2" width="12" height="12" fill="none" stroke="currentColor" strokeWidth="1.5" strokeDasharray="3 2" /></svg>,
  policies: <svg viewBox="0 0 16 16" aria-hidden="true"><path d="M8 1.5 13.5 4v4c0 3.2-2.4 5.6-5.5 6.5C4.9 13.6 2.5 11.2 2.5 8V4z" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinejoin="round" /></svg>,
  ingress: <svg viewBox="0 0 16 16" aria-hidden="true"><path d="M14 8H5 M8 4.5 4.5 8 8 11.5" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" /><rect x="1.5" y="2" width="1.5" height="12" fill="currentColor" /></svg>,
  credentials: <svg viewBox="0 0 16 16" aria-hidden="true"><circle cx="5.5" cy="8" r="3" fill="none" stroke="currentColor" strokeWidth="1.5" /><path d="M8.5 8h6 M12.5 8v2.5 M14.5 8v2" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" /></svg>,
  test: <svg viewBox="0 0 16 16" aria-hidden="true"><path d="M2 8h9 M8 4.5 11.5 8 8 11.5" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" /><rect x="13" y="2" width="1.5" height="12" fill="currentColor" /></svg>,
  sun: <svg viewBox="0 0 16 16" aria-hidden="true"><circle cx="8" cy="8" r="3" fill="none" stroke="currentColor" strokeWidth="1.5" /><path d="M8 1.5v2M8 12.5v2M1.5 8h2M12.5 8h2M3.4 3.4l1.4 1.4M11.2 11.2l1.4 1.4M12.6 3.4l-1.4 1.4M4.8 11.2l-1.4 1.4" stroke="currentColor" strokeWidth="1.5" strokeLinecap="square" /></svg>,
  moon: <svg viewBox="0 0 16 16" aria-hidden="true"><path d="M13.2 10.1A5.5 5.5 0 0 1 5.9 2.8a5.5 5.5 0 1 0 7.3 7.3z" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinejoin="round" /></svg>,
};

type Tab = "overview" | "sandboxes" | "classes" | "policies" | "ingress" | "credentials" | "test";

export function tabOf(r: Route): Tab {
  switch (r.page) {
    case "sandboxes": case "sandbox": case "new": return "sandboxes";
    case "classes": return "classes";
    case "policies": case "policy-edit": return "policies";
    case "ingress": case "ingress-edit": return "ingress";
    case "credentials": return "credentials";
    case "test": return "test";
    default: return "overview";
  }
}

export type Crumb = [string, string?];

export function Shell({ route, crumbs, children }: { route: Route; crumbs: Crumb[]; children: ReactNode }) {
  const { session, team, setTeam } = useApp();
  const tab = tabOf(route);
  const health = useAsync(() => api.health(), [], { poll: 15000 });
  const ov = useAsync(() => api.overview(team), [team], { poll: 30000 });
  const [pop, setPop] = useState(false);
  const [theme, setTheme] = useState<ThemeMode>(initialTheme);
  const footRef = useRef<HTMLDivElement>(null);

  const toggleTheme = () => {
    const next: ThemeMode = theme === "dark" ? "light" : "dark";
    setTheme(next);
    document.documentElement.dataset.theme = next;
    try { localStorage.setItem(THEME_KEY, next); } catch { /* ignore */ }
  };

  useEffect(() => {
    if (!pop) return;
    const off = (e: MouseEvent) => { if (!footRef.current?.contains(e.target as Node)) setPop(false); };
    const esc = (e: KeyboardEvent) => { if (e.key === "Escape") setPop(false); };
    document.addEventListener("click", off);
    document.addEventListener("keydown", esc);
    return () => { document.removeEventListener("click", off); document.removeEventListener("keydown", esc); };
  }, [pop]);

  const h = health.data;
  // Fail closed in the UI too: no answer is not "normal".
  const state = h?.state ?? (health.error ? "unknown" : "loading");
  const bad = state === "closed" || state === "degraded" || state === "unknown";
  const statusText = state === "ok" ? "All systems normal" : state === "closed" ? "All egress blocked" : state === "degraded" ? "Something needs a look" : state === "unknown" ? "Status unknown" : "Checking…";
  const off = ov.data?.policiesRejected || 0;

  const nav = (t: Tab, label: string, hrefTo: string, extra?: ReactNode) => (
    <a href={hrefTo} aria-current={tab === t ? "page" : undefined}>{I[t]}{label}{extra}</a>
  );

  return (
    <div className="app">
      <aside className="side" aria-label="boxe">
        <a className="brand" href="#overview" aria-label="boxe, overview">
          <span className="brand-mark"><img src={logo} alt="" /></span>
          <span className="brand-word"><b>b<i>o</i>xe</b><span>CONSOLE</span></span>
        </a>
        <div className="teamsw"><label htmlFor="team">Team</label>
          <select className="select" id="team" value={team} onChange={(e) => setTeam(e.target.value)}>
            <option value="">All teams</option>
            {session.namespaces.map((n) => <option key={n} value={n}>{n}</option>)}
          </select>
        </div>
        <nav className="nav" aria-label="Sections">
          {nav("overview", "Overview", "#overview")}
          <span className="navh">Workloads</span>
          {nav("sandboxes", "Sandboxes", "#sandboxes")}
          {nav("classes", "Sandbox Classes", "#classes")}
          <span className="navh">Access</span>
          {nav("policies", "Egress Policies", "#policies", off ? <span className="count">{off} off</span> : null)}
          {nav("ingress", "Ingress Policies", "#ingress")}
          {nav("credentials", "Credentials", "#credentials")}
          <span className="navh">Tools</span>
          {nav("test", "Test a request", "#test")}
        </nav>
        <div className="side-foot" ref={footRef}>
          <div className="me-row"><b>{session.user.username}</b>Your own Kubernetes permissions</div>
          <button type="button" className={"status" + (bad ? " bad" : "")} aria-expanded={pop} aria-controls="statusPop" onClick={() => setPop(!pop)}>
            <span className="dot" /><span>{statusText}</span>
          </button>
          {pop && (
            <div className="pop" id="statusPop" role="dialog" aria-label="boxe status">
              <b>{state === "ok" ? "boxe is enforcing normally" : state === "closed" ? "boxe is blocking everything" : state === "degraded" ? "boxe is enforcing, with problems" : "boxe's status is unknown"}</b>
              {h ? <ul>{h.items.map((it, i) => <li key={i} className={it.ok ? "" : "bad"}><span>{it.name}</span><span>{it.detail}</span></li>)}</ul>
                : health.error ? <p className="muted" style={{ fontSize: "var(--s-2)" }}>{health.error}</p> : null}
              <p className="muted" style={{ fontSize: "var(--s-1)" }}>When anything is unknown, boxe blocks instead of guessing.</p>
              <div className="demo"><span>Connected to <span className="mono">{session.context}</span> at <span className="mono">{session.server}</span>. boxe {session.version}.</span></div>
            </div>
          )}
        </div>
      </aside>
      <div className="content">
        <div className="bar"><div className="bar-in">
          <nav className="where" aria-label="Breadcrumb">
            {crumbs.map(([l, to], i) => (
              <span key={i} style={{ display: "contents" }}>
                {i > 0 && <span aria-hidden="true">//</span>}
                {to ? <a href={to}>{l}</a> : i === crumbs.length - 1 ? <b aria-current="page">{l}</b> : <span>{l}</span>}
              </span>
            ))}
          </nav>
          <div className="bar-tools">
            <button
              type="button"
              className="btn theme-btn"
              onClick={toggleTheme}
              aria-label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
              title={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
            >
              {theme === "dark" ? I.sun : I.moon}
            </button>
            <a className="btn primary" href="#new">New Sandbox</a>
          </div>
        </div></div>
        {state === "closed" && (
          <div className="banner" role="alert"><div className="banner-in"><b>All egress is blocked.</b>
            <span>boxe can't trust its policy list because the schema sentinel is missing. Restore it by upgrading the release: <span className="mono">helm -n boxe-system upgrade boxe deploy/charts/boxe --reuse-values</span>.</span></div></div>
        )}
        {session.warnings.length > 0 && (
          <div className="warnbar"><div className="banner-in">{session.warnings.map((w, i) => <span key={i}>{w}</span>)}</div></div>
        )}
        <main id="view">{children}</main>
      </div>
    </div>
  );
}
