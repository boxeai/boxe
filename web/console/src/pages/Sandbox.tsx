import { useCallback, useState } from "react";
import { api, errorText } from "../api/client";
import type { PolicyStatus, SandboxState, SandboxSummary } from "../api/types";
import { Activity } from "../components/Activity";
import { Cli, ErrorNote, Loading, Pill, PolicyLinks, Refusal } from "../components/bits";
import { IngressTable, ReachTable } from "../components/Reach";
import { perm, prefill, useApp } from "../lib/app";
import { fmtAge, plural, shortCreator } from "../lib/format";
import { useAsync } from "../lib/hooks";
import { href } from "../lib/route";

/** The list's three states: the server's rowState, else worked out from the summary. */
export function stateOf(s: SandboxSummary): SandboxState {
  if (s.rowState) return s.rowState;
  if (s.state === "Ambiguous" || s.podPhase === "Failed") return "Problem";
  if (s.bound && s.certificate.issued) return "Running";
  return "Starting";
}

const names = (l: PolicyStatus[] | null) => new Set((l || []).map((p) => p.name.split("/").pop()));

export function SandboxPage({ ns, name }: { ns: string; name: string }) {
  const { session, toast } = useApp();
  const [tab, setTab] = useState<"activity" | "reach" | "settings">("activity");
  const [shell, setShell] = useState(false);
  const [poll, setPoll] = useState(15000);
  const sb = useAsync(async () => {
    const s = await api.sandbox(ns, name);
    setPoll(stateOf(s) === "Starting" ? 2000 : 15000);
    return s;
  }, [ns, name], { poll });
  const [blocked, setBlocked] = useState(0);
  const onBlocked = useCallback((n: number) => setBlocked(n), []);
  const s = sb.data;

  if (!s) return sb.error ? <><div className="head"><div><h1>{name}</h1></div></div><ErrorNote error={sb.error} retry={sb.reload} /><p style={{ marginTop: 16 }}><a href="#sandboxes">Back to Sandboxes</a></p></> : <Loading what={name} />;

  const st = stateOf(s);
  const exec = perm(session, ns, "exec");
  const events = perm(session, ns, "readEvents");
  const labels = s.labels || {};
  const from = s.kind === "Sandbox" || s.class
    ? (s.class ? <span>class <a href={href.cls(s.class)}>{s.class}</a></span> : null)
    : s.template ? <span>from template {s.template}</span> : null;
  const tabs: [typeof tab, string][] = [["activity", "Activity"], ["reach", "Can reach"], ["settings", "Settings"]];

  return (
    <>
      <div className="head">
        <div>
          <h1>{s.name}</h1>
          <div className="sb-meta"><Pill state={st} />{from}{s.creator && <span>created by {shortCreator(s.creator)}</span>}<span>{fmtAge(s.createdAt)} old</span></div>
        </div>
        <div className="sb-actions">
          <button type="button" className="btn" aria-expanded={shell} disabled={st !== "Running" || !exec.allowed} title={exec.allowed ? undefined : exec.text} onClick={() => setShell(!shell)}>Open a shell</button>
        </div>
      </div>
      {!exec.allowed && <p className="muted" style={{ fontSize: "var(--s-1)", marginTop: -14, marginBottom: 16 }}>{exec.text}</p>}
      {shell && (
        <section className="card" aria-label="Open a shell" style={{ marginBottom: 16 }}>
          <div className="card-head"><div><h2>Open a shell</h2><p>Run this in your terminal. It connects through Kubernetes with your own permissions.</p></div><button type="button" className="btn small" onClick={() => setShell(false)}>Close</button></div>
          <div className="card-body"><Cli text={`boxectl sandbox shell ${s.name} -n ${s.namespace}`} /></div>
        </section>
      )}
      {st !== "Running" && <Wiring s={s} st={st} />}
      <div className="subtabs" role="tablist" onKeyDown={(e) => {
        if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
        const i = tabs.findIndex(([t]) => t === tab), n = tabs[(i + (e.key === "ArrowRight" ? 1 : tabs.length - 1)) % tabs.length]!;
        setTab(n[0]);
        (e.currentTarget.querySelector(`[data-tab="${n[0]}"]`) as HTMLElement | null)?.focus();
      }}>
        {tabs.map(([t, l]) => (
          <button type="button" role="tab" key={t} data-tab={t} aria-selected={tab === t} tabIndex={tab === t ? 0 : -1} onClick={() => setTab(t)}>
            {l}{t === "activity" && blocked > 0 && <span className="n red">{blocked} blocked</span>}
          </button>
        ))}
      </div>
      <div role="tabpanel">
        <div hidden={tab !== "activity"}>
          {events.allowed
            ? <Activity ns={ns} name={name} labels={labels} onBlocked={onBlocked} />
            : <section className="card"><div className="empty">Activity is unavailable. {events.text}</div></section>}
        </div>
        {tab === "reach" && <ReachTab s={s} />}
        {tab === "settings" && <Settings s={s} st={st} onShell={() => setShell(true)} onDeleted={() => { toast(s.name + " deleted"); location.hash = "#sandboxes"; }} />}
      </div>
    </>
  );
}

function Wiring({ s, st }: { s: SandboxSummary; st: SandboxState }) {
  const steps: [string, string, boolean][] = [
    ["Request recorded", s.creator ? `Created as ${shortCreator(s.creator)}.` : "The claim exists.", true],
    ["VM assigned", s.pod ? `${s.warmPool && s.kind !== "Sandbox" ? "A warm VM" : "A VM"}${s.node ? " on " + s.node : ""}.` : "Waiting for a VM.", !!s.pod],
    ["Bound to its claim", s.bound ? "The VM is this Sandbox now, and nothing else." : st === "Problem" ? "More than one VM claims to be this Sandbox." : "Waiting for the binding.", s.bound],
    ["Identity issued", s.certificate.issued ? "A short-lived certificate, kept outside the VM." : "Waiting for the certificate.", s.certificate.issued],
    [(s.egressPolicies || []).length ? "Policies applied" : "No policies apply", (s.egressPolicies || []).length ? (s.egressPolicies || []).map((p) => p.name).join(", ") + "." : "It won't be able to reach anything.", s.bound && s.certificate.issued],
  ];
  const at = steps.findIndex((x) => !x[2]);
  return (
    <section className="card" role="status" style={{ marginBottom: 16 }}>
      <div className="card-head"><div><h2>{st === "Problem" ? s.name + " has a problem" : "Setting up " + s.name}</h2>{(s.warnings || []).length > 0 && <p>{(s.warnings || []).join(". ")}.</p>}</div></div>
      <div className="card-body"><ol className="steps">{steps.map(([t, d, ok], i) => (
        <li key={t} className={ok ? "" : i === at ? (st === "Problem" ? "stop" : "now") : "pending"}><div><b>{t}</b><span>{d}</span></div></li>
      ))}</ol></div>
    </section>
  );
}

function ReachTab({ s }: { s: SandboxSummary }) {
  const pols = useAsync(() => api.egressPolicies(s.namespace), [s.namespace]);
  const want = names(s.egressPolicies);
  const sel = (pols.data || []).filter((p) => want.has(p.object.metadata.name));
  return (
    <section className="card">
      <div className="card-head"><div><h2>What {s.name} can reach</h2><p>Its class's labels decide which Egress Policies apply. The Sandbox can't change them.</p></div></div>
      <div className="card-body flush">
        {pols.error ? <div className="card-body"><ErrorNote error={pols.error} retry={pols.reload} /></div> : !pols.data ? <Loading /> : <ReachTable pols={sel} />}
      </div>
    </section>
  );
}

function Settings({ s, st, onShell, onDeleted }: { s: SandboxSummary; st: SandboxState; onShell: () => void; onDeleted: () => void }) {
  const { session } = useApp();
  const ing = useAsync(() => api.ingressPolicies(s.namespace), [s.namespace]);
  const [confirm, setConfirm] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string>();
  const del = perm(session, s.namespace, "deleteSandbox");
  const exec = perm(session, s.namespace, "exec");
  const want = names(s.ingressPolicies);
  const ingPols = (ing.data || []).filter((p) => want.has(p.object.metadata.name)).map((p) => p.object);
  const c = s.certificate;
  const nowMs = Date.now();
  const life = c.notAfter && c.recordedAt ? new Date(c.notAfter).getTime() - new Date(c.recordedAt).getTime() : 0;
  const used = c.recordedAt ? nowMs - new Date(c.recordedAt).getTime() : 0;
  const left = c.notAfter ? Math.round((new Date(c.notAfter).getTime() - nowMs) / 60000) : 0;
  const ports = s.ports || [];
  const hosts = s.hostnames || [];

  async function remove() {
    setBusy(true); setErr(undefined);
    try { await api.deleteSandbox(s.namespace, s.name); onDeleted(); } catch (e) { setErr(errorText(e)); setBusy(false); }
  }

  return (
    <>
      {(s.warnings || []).length > 0 && <div className="note audit" style={{ marginBottom: 16 }}><b>Worth a look</b>{(s.warnings || []).map((w, i) => <span key={i}>{w.replace(/^\w/, (x) => x.toUpperCase())}.</span>)}</div>}
      <section className="card">
        <div className="card-head"><div><h2>Identity</h2><p>Who boxe says this Sandbox is. A new Sandbox with the same name gets the same SPIFFE ID and a new UID.</p></div></div>
        <div className="srow"><div><h3>SPIFFE ID</h3><p>Used in audit logs and cloud trust policies.</p></div><div className="val">{s.spiffeID || "None yet"}</div></div>
        <div className="srow"><div><h3>Pod UID</h3><p>The VM currently hosting it. The identity belongs to the Sandbox, not the VM.</p></div><div className="val">{s.podUID || "None"}</div></div>
        {c.issued ? (
          <div className="srow"><div><h3>Certificate</h3><p>Short-lived and kept outside the VM. {left > 0 ? "Expires in " + plural(left, "minute") + "; it renews before then." : "Renewing now."} If it can't renew, the Sandbox loses all access.</p>
            {life > 0 && <div className="meter" role="img" aria-label={`${Math.round(used / 60000)} of ${Math.round(life / 60000)} minutes used`} style={{ maxWidth: 320 }}><span style={{ width: Math.min(100, Math.max(0, (used / life) * 100)).toFixed(0) + "%" }} /></div>}</div>
            <div className="val">{life > 0 ? `${Math.round(used / 60000)} of ${Math.round(life / 60000)} min` : "Issued"}</div></div>
        ) : <div className="srow"><div><h3>Certificate</h3><p>{c.known ? "Not issued for the current VM." : "boxe-node hasn't recorded one yet."} Without it the Sandbox can't reach anything.</p></div><div className="val">None</div></div>}
        <div className="srow"><div><h3>Labels</h3><p>Set by {s.class ? "the class " + s.class : s.template ? "the template " + s.template : "its class"}, never by the Sandbox. They decide which policies apply.</p></div><div className="val">{Object.entries(s.labels || {}).map(([k, v]) => <div key={k}>{k}={v}</div>)}{!Object.keys(s.labels || {}).length && "None"}</div></div>
        <div className="srow"><div><h3>{s.class ? "Class" : "Template"}</h3><p>{s.class ? "Chosen when it was created. A later change to the class doesn't change it." : "A claim written directly, from a hand-written template."}</p></div>
          <div className="val">{s.class ? <a href={href.cls(s.class)}>{s.class}</a> : s.template || "Unknown"}</div></div>
        <div className="srow"><div><h3>Runs on</h3></div><div className="val">{s.node || "Nothing"}{s.sandbox ? " / " + s.sandbox : ""}</div></div>
      </section>
      <section className="card">
        <div className="card-head"><div><h2>Access</h2></div></div>
        <div className="srow"><div><h3>Web address</h3><p>{ports.length ? "Only through boxe's ingress gateway." : "It exposes no ports, so nothing can connect to it."}</p></div>
          <div className="val">{hosts.length ? hosts.map((h) => <div key={h.port}>https://{h.host}</div>) : "None"}</div></div>
        {ports.length > 0 && <div className="card-body flush" style={{ borderBottom: "1px solid var(--hair)" }}>
          {ing.error ? <div className="card-body"><ErrorNote error={ing.error} /></div> : !ing.data ? <Loading /> : <IngressTable pols={ingPols} creator={s.creator} />}</div>}
        <div className="srow"><div><h3>Shell</h3><p>Runs through Kubernetes with your own permissions, never through the ingress gateway.</p></div>
          <div><button type="button" className="btn" disabled={st !== "Running" || !exec.allowed} title={exec.allowed ? undefined : exec.text} onClick={onShell}>Show command</button></div></div>
        <div className="srow"><div><h3>Egress Policies</h3><p>Selected by its labels. They decide what it can reach.</p></div>
          <PolicyLinks items={s.egressPolicies || []} tags to={(n) => href.policy(s.namespace, n)} none="None select it, so it can't reach anything." /></div>
      </section>
      <section className="card danger">
        <div className="card-head"><div><h2>Delete Sandbox</h2><p>Deletes the VM and everything in its workspace. It loses all access straight away. This can't be undone.</p></div></div>
        <div className="card-body">
          {confirm ? (
            <div className="row" role="alertdialog" aria-label={"Delete " + s.name}><span style={{ fontWeight: 600 }}>Delete {s.name} for good?</span>
              <button type="button" className="btn danger primary" disabled={busy} onClick={remove}>{busy ? "Deleting…" : "Delete " + s.name}</button>
              <button type="button" className="btn" autoFocus onClick={() => setConfirm(false)}>Cancel</button></div>
          ) : <><button type="button" className="btn danger" disabled={!del.allowed} onClick={() => setConfirm(true)}>Delete {s.name}</button><Refusal text={del.allowed ? "" : del.text} /></>}
          {err && <p className="err" role="alert" style={{ marginTop: 10 }}>{err}</p>}
        </div>
      </section>
      <p style={{ marginTop: 16 }}><a href="#test" onClick={() => { prefill.testAs = `sb:${s.namespace}/${s.name}`; }}>Test a request as {s.name}</a></p>
    </>
  );
}
