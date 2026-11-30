import { useState } from "react";
import type { SandboxClass } from "../api/types";
import { Cli, ErrorNote, Head, Loading, PolicyLinks } from "../components/bits";
import { perm, prefill, useApp } from "../lib/app";
import { AcceptedTag, allowedText, CLASS_LABEL, LevelBadge, levelText, runsAs, useClassesIn } from "../lib/classes";
import { href } from "../lib/route";

/** One class, with the Teams it may be used in and its view from each. */
type Row = { name: string; byNs: Record<string, SandboxClass> };

export function Classes({ sel }: { sel?: string }) {
  const { session, team } = useApp();
  const nss = team ? [team] : session.namespaces;
  const cls = useClassesIn(nss, { poll: 30000 });
  const [pick, setPick] = useState<string | undefined>(sel);

  const rows: Row[] = [];
  for (const ns of nss) {
    for (const c of cls.data?.byNs[ns] || []) {
      let r = rows.find((x) => x.name === c.name);
      if (!r) rows.push((r = { name: c.name, byNs: {} }));
      r.byNs[ns] = c;
    }
  }
  rows.sort((a, b) => a.name.localeCompare(b.name));
  const cur = rows.find((r) => r.name === pick) || rows[0];
  const all = !team;

  return (
    <>
      <Head title="Sandbox Classes" sub={<>A class is a kind of Sandbox: its runtime, security level and user, image, size and labels. The labels decide which policies apply; each Sandbox declares its own ports. Platform admins write classes; you see the ones you may use {team ? "in " + team : "in each team"}, and can't change them here.</>} />
      {cls.data && cls.data.warnings.length > 0 && <div className="note audit" style={{ marginBottom: 16 }}><b>Worth knowing</b>{cls.data.warnings.map((w, i) => <span key={i}>{w}</span>)}</div>}
      {cls.error && !cls.data ? <ErrorNote error={cls.error} retry={cls.reload} /> : !cls.data ? <Loading what="classes" /> : !rows.length ? (
        <section className="card"><div className="empty">No Sandbox Classes you may use in {team || "any team"}. A platform admin grants the <span className="mono">use</span> verb on a class to a team.</div></section>
      ) : <>
        <section className="card"><div className="card-body flush wrap"><table className="tbl">
          <thead><tr><th>Class</th><th>Security</th>{all && <th>Teams</th>}<th>Image</th><th>Size</th><th>Runs as</th></tr></thead>
          <tbody>{rows.map((r) => {
            const c = Object.values(r.byNs)[0]!, on = r === cur;
            const choose = () => setPick(r.name);
            return (
              <tr key={r.name} className={"click" + (on ? " sel" : "")} tabIndex={0} aria-current={on ? "true" : undefined} onClick={choose}
                onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); choose(); } }}>
                <td><b>{r.name}</b> <AcceptedTag c={c} /><span className="sub mono">{c.runtimeClassName}</span></td>
                <td><LevelBadge c={c} /></td>
                {all && <td>{Object.keys(r.byNs).join(", ")}</td>}
                <td><span className="mono">{c.image}</span><span className="sub">Other images: {allowedText(c)}</span></td>
                <td className="num" style={{ whiteSpace: "nowrap" }}>{c.cpu} vCPU, {c.memory}<span className="sub">up to {c.maxCPU} vCPU, {c.maxMemory}</span></td>
                <td className="num">{runsAs(c)}</td>
              </tr>
            );
          })}</tbody></table></div></section>
        {cur && <Detail key={cur.name} r={cur} />}
      </>}
    </>
  );
}

function Detail({ r }: { r: Row }) {
  const { session } = useApp();
  const nss = Object.keys(r.byNs);
  const [ns, setNs] = useState(nss[0]!);
  const c = r.byNs[ns] || Object.values(r.byNs)[0]!;
  const can = perm(session, ns, "createSandbox");
  const labels = Object.entries(c.labels).sort(([a], [b]) => (a === CLASS_LABEL ? 1 : b === CLASS_LABEL ? -1 : a.localeCompare(b)));
  return (
    <section className="card" aria-label={"Class " + c.name}>
      <div className="card-head"><div><h2>{c.name}</h2><p>{levelText(c)}</p></div>
        <div className="row">
          {nss.length > 1 && <><label className="sr" htmlFor="clsNs">Team</label>
            <select className="select narrow" id="clsNs" value={ns} onChange={(e) => setNs(e.target.value)}>{nss.map((n) => <option key={n}>{n}</option>)}</select></>}
          <a className="btn small" href="#sandboxes" onClick={() => { prefill.listClass = c.name; }}>See its Sandboxes</a>
          {can.allowed && c.accepted !== "False"
            ? <a className="btn small primary" href="#new" onClick={() => { prefill.newClass = ns + "/" + c.name; }}>New Sandbox</a>
            : <button type="button" className="btn small primary" disabled title={can.allowed ? "The class is not accepted." : can.text}>New Sandbox</button>}
        </div></div>
      {c.accepted !== "True" && (
        <div className="card-body" style={{ borderBottom: "1px solid var(--border)" }}>
          <div className={"note " + (c.accepted === "False" ? "bad" : "audit")}><b>{c.accepted === "False" ? "boxe-controller does not accept this class" : "Not checked yet"}</b>
            <span>{c.accepted === "False" ? (c.acceptedMessage || "") + " It makes no Sandboxes until an admin fixes it." : "boxe-controller hasn't reported on this version of the class yet."}</span></div>
        </div>
      )}
      <div className="srow"><div><h3>Security level</h3><p>Chosen by the admin. It decides what code can do inside its own VM, never on the node.</p></div><div className="val"><LevelBadge c={c} /></div></div>
      <div className="srow"><div><h3>Runtime</h3></div><div className="val mono">{c.runtimeClassName}</div></div>
      <div className="srow"><div><h3>Image</h3><p>The default, and what else a new Sandbox may run.</p></div>
        <div className="val"><div className="mono">{c.image}</div><div className="muted">Other images: {allowedText(c)}</div></div></div>
      <div className="srow"><div><h3>Size</h3><p>The default, and the most a new Sandbox may ask for.</p></div>
        <div className="val num">{c.cpu} vCPU, {c.memory}<div className="muted">at most {c.maxCPU} vCPU, {c.maxMemory}</div></div></div>
      <div className="srow"><div><h3>Disk</h3></div><div className="val">{c.disk || <span className="muted">None</span>}</div></div>
      <div className="srow"><div><h3>Runs as</h3><p>The user agent code runs as. At NonRoot the admin may choose it; it is never root and gets no capabilities.</p></div><div className="val mono">{runsAs(c)}</div></div>
      <div className="srow"><div><h3>Ports</h3><p>Each Sandbox declares its own when it is created. Only those can be reached through the ingress gateway, and only if an Ingress Policy allows it.</p></div><div className="val muted">Per Sandbox</div></div>
      <div className="srow"><div><h3>Labels</h3><p>On every Sandbox of the class. Policies select on them.</p></div>
        <div className="val mono">{labels.map(([k, v]) => <div key={k}>{k}={v}</div>)}</div></div>
      <div className="srow"><div><h3>Environment</h3><p>Set by the class. A Sandbox can add variables but not set these again.</p></div>
        <div className="val mono">{c.env.length ? c.env.map((e) => <div key={e}>{e}</div>) : <span className="muted">None</span>}</div></div>
      <div className="srow"><div><h3>Egress Policies in {ns}</h3><p>Selected by its labels. They decide what its Sandboxes can reach.</p></div>
        <PolicyLinks items={c.egressPolicies} tags to={(n) => href.policy(ns, n)} none="None. Its Sandboxes can't reach anything." /></div>
      <div className="srow"><div><h3>Ingress Policies in {ns}</h3><p>They decide who can reach its Sandboxes.</p></div>
        <PolicyLinks items={c.ingressPolicies} to={(n) => href.ingress(ns, n)} none="None. Nobody can reach its Sandboxes." /></div>
      {c.warnings.length > 0 && (
        <div className="card-body" style={{ borderBottom: "1px solid var(--border)" }}>
          <div className="note audit"><b>Warnings</b>{c.warnings.map((w, i) => <span key={i}>{w}</span>)}</div>
        </div>
      )}
      <div className="card-body">
        <details><summary>See it from the command line</summary><Cli text={`boxectl sandbox classes -n ${ns}`} /></details>
      </div>
    </section>
  );
}
