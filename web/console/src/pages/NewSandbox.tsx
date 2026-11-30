import { useEffect, useState } from "react";
import { api, errorText } from "../api/client";
import type { TemplateItem } from "../api/types";
import { Cli, ErrorNote, Loading } from "../components/bits";
import { ReachTable } from "../components/Reach";
import { perm, prefill, useApp } from "../lib/app";
import { DNS_LABEL } from "../lib/format";
import { useAsync } from "../lib/hooks";
import { href } from "../lib/route";
import { tplInfo } from "./Templates";

export function NewSandbox() {
  const { session, team, toast } = useApp();
  const pre = prefill.newTemplate?.split("/");
  const [ns, setNs] = useState(() => pre?.[0] || team || session.namespaces.find((n) => perm(session, n, "createSandbox").allowed) || session.namespaces[0] || "");
  const [tpl, setTpl] = useState(pre?.[1] || "");
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string>();
  useEffect(() => { prefill.newTemplate = undefined; }, []);

  const tpls = useAsync(() => api.templates(ns), [ns]);
  const pols = useAsync(() => api.egressPolicies(ns), [ns]);
  const items = (tpls.data || []).filter((t) => tplInfo(t).namespace === ns);
  const cur: TemplateItem | undefined = items.find((t) => tplInfo(t).name === tpl) || items[0];
  const info = cur ? tplInfo(cur) : undefined;
  useEffect(() => { if (info && info.name !== tpl) setTpl(info.name); }, [info, tpl]);

  const can = perm(session, ns, "createSandbox");
  const room = 63 - Math.max(0, ...(info?.ports || []).map((p) => String(p).length + 1));
  const problem = !name ? "Enter a name."
    : !DNS_LABEL.test(name) ? "Use lowercase letters, numbers and hyphens. Start and end with a letter or number."
    : name.length > room ? `Keep it to ${room} characters so its web address fits.` : "";
  const want = new Set((cur?.egressPolicies || []).map((p) => p.name.split("/").pop()));
  const reach = (pols.data || []).filter((p) => want.has(p.object.metadata.name));

  async function create() {
    if (problem || !can.allowed || !info) return;
    setBusy(true); setErr(undefined);
    try {
      await api.createSandbox(ns, name, info.name);
      toast("Creating " + name);
      location.hash = href.sandbox(ns, name);
    } catch (e) { setErr(errorText(e)); setBusy(false); }
  }

  return (
    <>
      <div className="head"><div><h1>New Sandbox</h1><p>Pick a template and a name. The template decides what the Sandbox can reach.</p></div></div>
      <div className="grid2">
        <section className="card"><div className="card-body">
          <form className="form" onSubmit={(e) => { e.preventDefault(); void create(); }}>
            <div className="field"><label htmlFor="newNs">Team</label>
              <select className="input" id="newNs" value={ns} onChange={(e) => { setNs(e.target.value); setTpl(""); }}>
                {session.namespaces.map((n) => <option key={n}>{n}</option>)}
              </select>
              {!can.allowed && <span className="err">{can.text} Ask a {ns} team lead.</span>}
            </div>
            <fieldset className="field" style={{ border: 0, padding: 0, margin: 0 }}><legend>Template</legend>
              {tpls.error ? <ErrorNote error={tpls.error} retry={tpls.reload} /> : !tpls.data ? <Loading /> : !items.length ? <p className="muted">No templates in {ns}.</p> : (
                <div className="choices">{items.map((t) => {
                  const i = tplInfo(t);
                  return (
                    <label className="choice" key={i.name}>
                      <input type="radio" name="tpl" value={i.name} checked={i.name === info?.name} onChange={() => setTpl(i.name)} />
                      <b>{i.name}</b><span className="tag">{t.ready ? "Ready now" : "Starts in a few seconds"}</span>
                      {i.description && <span className="sub">{i.description}</span>}
                      <span className="sub">{i.memory || "?"} memory{i.cpu ? `, ${i.cpu} vCPU` : ""}{i.ports.length ? ", serves port " + i.ports.join(", ") : ""}</span>
                    </label>
                  );
                })}</div>
              )}
            </fieldset>
            <div className="field"><label htmlFor="newName">Name</label>
              <input className="input mono" id="newName" value={name} spellCheck={false} autoComplete="off" aria-describedby="nameHint" aria-invalid={!!problem && !!name}
                onChange={(e) => setName(e.target.value.trim())} />
              {problem && name ? <span className="err" id="nameHint">{problem}</span>
                : <span className="hint" id="nameHint">The name is the Sandbox's identity, and audit logs and cloud permissions refer to it.</span>}
            </div>
            {err && <p className="err" role="alert">{err}</p>}
            <div className="row">
              <button type="submit" className="btn primary" disabled={!!problem || !can.allowed || !info || busy}>{busy ? "Creating…" : "Create Sandbox"}</button>
              <a className="btn" href="#sandboxes">Cancel</a>
            </div>
            <details><summary>Use the command line instead</summary>
              <Cli text={`boxectl sandbox create ${name || "<name>"} --template ${info?.name || "<template>"} -n ${ns}`} /></details>
          </form>
        </div></section>
        <section className="card" aria-live="polite">
          <div className="card-head"><div><h2>It will be able to reach</h2><p>From the Egress Policies that select {info?.name || "the template"}.</p></div></div>
          <div className="card-body flush">{pols.error ? <div className="card-body"><ErrorNote error={pols.error} /></div> : !pols.data || !tpls.data ? <Loading /> : <ReachTable pols={reach} />}</div>
        </section>
      </div>
    </>
  );
}
