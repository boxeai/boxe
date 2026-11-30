import { useEffect, useMemo, useState } from "react";
import { api, errorText } from "../api/client";
import type { CheckResult } from "../api/types";
import { ErrorNote, Loading, Msgs, Refusal } from "../components/bits";
import { IngressTable } from "../components/Reach";
import { perm, useApp } from "../lib/app";
import { copyText, useAsync, useDebounced } from "../lib/hooks";
import { plural } from "../lib/format";
import { fieldWhere, ingressForm, ingressObject, PROFILE, selectorText, type FromKind, type IngressForm, type IRuleForm } from "../lib/policy";

const KINDS: [FromKind, string][] = [["creator", "Whoever created the Sandbox"], ["groups", "People in groups"], ["emails", "Specific people"], ["sandboxes", "Other Sandboxes"], ["spiffeIDs", "Services"]];

export function IngressEditor({ ns, name }: { ns?: string; name?: string }) {
  const { session, team } = useApp();
  const editing = !!(ns && name);
  const item = useAsync(() => (editing ? api.ingressPolicy(ns!, name!) : Promise.resolve(null)), [ns, name]);
  if (editing && item.error) return <><div className="head"><div><h1>{name}</h1></div></div><ErrorNote error={item.error} retry={item.reload} /></>;
  if (editing && !item.data) return <Loading />;
  const start = team || session.namespaces.find((n) => perm(session, n, "writeIngressPolicy").allowed) || session.namespaces[0] || "";
  return <Editor initial={item.data ? ingressForm(item.data.object, item.data.object.metadata.namespace) : ingressForm(null, start)} />;
}

function Editor({ initial }: { initial: IngressForm }) {
  const { session, toast } = useApp();
  const [d, setD] = useState<IngressForm>(initial);
  const set = (p: Partial<IngressForm>) => setD((x) => ({ ...x, ...p }));
  const setRule = (i: number, p: Partial<IRuleForm>) => setD((x) => ({ ...x, rules: x.rules.map((r, j) => (j === i ? { ...r, ...p } : r)) }));
  const [check, setCheck] = useState<CheckResult>();
  const [checkErr, setCheckErr] = useState<string>();
  const [busy, setBusy] = useState(false);
  const [saveErr, setSaveErr] = useState<string>();
  const [confirmDel, setConfirmDel] = useState(false);
  const can = perm(session, d.ns, "writeIngressPolicy");
  const obj = useMemo(() => ingressObject(d), [d]);
  const dobj = useDebounced(obj, 300);
  const original = d.orig ? { namespace: d.orig.ns, name: d.orig.name } : undefined;

  useEffect(() => {
    let live = true;
    api.checkIngress(dobj, original).then((r) => { if (live) { setCheck(r); setCheckErr(undefined); } }, (e) => { if (live) setCheckErr(errorText(e)); });
    return () => { live = false; };
  }, [dobj]); // eslint-disable-line react-hooks/exhaustive-deps

  // DECISION(P8.4): the profiles offered are the boxe.dev/profile labels of
  // the classes the user may use in the namespace, which are what set them.
  const classes = useAsync(() => api.classes(d.ns), [d.ns]);
  const profiles = [...new Set((classes.data?.classes || []).map((c) => c.labels[PROFILE] || "").filter(Boolean))].sort();
  if (d.profile && !profiles.includes(d.profile)) profiles.unshift(d.profile);
  const invalid = check?.invalid || [], findings = check?.findings || [];
  const errs = (w: string) => invalid.filter((m) => fieldWhere(m.field) === w).map((m) => m.message);
  const loose = invalid.filter((m) => !["name", "sel"].includes(fieldWhere(m.field)) && !/^r\d+$/.test(fieldWhere(m.field)));
  const problems = invalid.length + findings.filter((f) => f.severity === "error").length;
  const warnN = findings.filter((f) => f.severity === "warning").length;
  const stale = obj !== dobj || !check;
  const nameProblem = !d.orig && !d.name ? "Give the policy a name." : "";
  const td = session.trustDomain || "<trust-domain>";

  async function save() {
    setBusy(true); setSaveErr(undefined);
    try {
      const r = d.orig ? await api.updateIngress(obj) : await api.createIngress(obj);
      toast((d.orig ? "Saved " : "Created ") + r.object.metadata.namespace + "/" + r.object.metadata.name);
      location.hash = "#ingress";
    } catch (e) { setSaveErr(errorText(e)); setBusy(false); }
  }
  async function remove() {
    if (!d.orig) return;
    setBusy(true);
    try { await api.deleteIngress(d.orig.ns, d.orig.name); toast("Deleted " + d.orig.ns + "/" + d.orig.name); location.hash = "#ingress"; }
    catch (e) { setSaveErr(errorText(e)); setBusy(false); }
  }

  return (
    <>
      <div className="head"><div><h1>{d.orig ? "Edit " + d.orig.name : "New Ingress Policy"}</h1><p>Say who may connect to which ports. Anyone not listed gets the same refusal as for a Sandbox that doesn't exist.</p></div></div>
      {!can.allowed && <div className="note bad" style={{ marginBottom: 16 }}><b>You can't write policies in {d.ns}</b><span>{can.text} Team leads can. You can still build one and copy its YAML.</span></div>}
      <div className="editor">
        <div className="stack">
          <section className="card"><div className="card-head"><div><h2>Basics</h2></div></div><div className="card-body form">
            <div className="two">
              <div className="field"><label htmlFor="iNs">Team</label>
                <select className="input" id="iNs" value={d.ns} disabled={!!d.orig} onChange={(e) => set({ ns: e.target.value, profile: "" })}>{session.namespaces.map((n) => <option key={n}>{n}</option>)}</select></div>
              <div className="field"><label htmlFor="iName">Name</label>
                <input className="input mono" id="iName" value={d.name} disabled={!!d.orig} autoComplete="off" spellCheck={false} onChange={(e) => set({ name: e.target.value.trim() })} />
                <Msgs errors={errs("name").length ? errs("name") : nameProblem ? [nameProblem] : []} /></div>
            </div>
            <div className="field"><label htmlFor="iProfile">Applies to Sandboxes labelled {PROFILE} =</label>
              {d.sel === "custom" && d.custom
                ? <><span className="mono">{selectorText(d.custom, d.ns).text}</span><span className="hint">A selector the form doesn't edit. It's kept as it is.</span></>
                : <select className="input" id="iProfile" value={d.sel === "all" ? "*" : d.profile} onChange={(e) => (e.target.value === "*" ? set({ sel: "all", profile: "" }) : set({ sel: "profile", profile: e.target.value }))}>
                  <option value="">Choose a profile</option><option value="*">Every Sandbox in {d.ns}</option>{profiles.map((x) => <option key={x}>{x}</option>)}</select>}
              <Msgs errors={[...(d.sel === "profile" && !d.profile ? ["Choose which Sandboxes it applies to."] : []), ...errs("sel")]} /></div>
          </div></section>
          {d.rules.map((r, i) => (
            <section className="card rulecard" key={i}>
              <div className="card-head"><div><h2>Rule {i + 1}</h2></div><button type="button" className="btn small" aria-label={`Remove rule ${i + 1}`} onClick={() => setD((x) => ({ ...x, rules: x.rules.filter((_, j) => j !== i) }))}>Remove</button></div>
              <div className="card-body form">
                <div className="field"><label htmlFor={`ir${i}ports`}>Ports</label>
                  <input className="input mono" id={`ir${i}ports`} value={r.ports} placeholder="8080" autoComplete="off" onChange={(e) => setRule(i, { ports: e.target.value })} /></div>
                <fieldset className="field" style={{ border: 0, margin: 0, padding: 0 }}><legend>Who can connect</legend>
                  {r.from.map((f, j) => {
                    const setFrom = (p: Partial<typeof f>) => setRule(i, { from: r.from.map((x, k) => (k === j ? { ...x, ...p } : x)) });
                    return (
                      <div className="route-ed" key={j}><div className="two">
                        <select className="input" aria-label={`Caller ${j + 1} kind`} value={f.kind} onChange={(e) => setFrom({ kind: e.target.value as FromKind, v: "", custom: undefined })}>
                          {KINDS.map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select>
                        {f.kind === "creator" ? <span className="hint" style={{ alignSelf: "center" }}>Read from the creator stamp set when the Sandbox was claimed.</span>
                          : f.kind === "sandboxes" ? (f.custom ? <span className="mono" style={{ alignSelf: "center" }}>{selectorText(f.custom, d.ns).text}</span>
                            : <select className="input" aria-label={`Caller ${j + 1} Sandboxes`} value={f.v} onChange={(e) => setFrom({ v: e.target.value })}>
                              <option value="">Sandboxes labelled…</option><option value="*">Every Sandbox in {d.ns}</option>{profiles.map((x) => <option key={x}>{x}</option>)}</select>)
                          : <input className="input mono" aria-label={`Caller ${j + 1}`} value={f.v} autoComplete="off" spellCheck={false} onChange={(e) => setFrom({ v: e.target.value })}
                            placeholder={f.kind === "groups" ? "research-team" : f.kind === "emails" ? "maria@example.com" : `spiffe://${td}/ns/ci/sa/runner`} />}
                      </div>
                        {r.from.length > 1 && <button type="button" className="link" style={{ fontSize: "var(--s-1)", justifySelf: "start" }} onClick={() => setRule(i, { from: r.from.filter((_, k) => k !== j) })}>Remove</button>}
                      </div>
                    );
                  })}
                  <button type="button" className="link" style={{ fontSize: "var(--s-2)", justifySelf: "start" }} onClick={() => setRule(i, { from: [...r.from, { kind: "groups", v: "" }] })}>Add a caller</button>
                </fieldset>
                <Msgs errors={errs("r" + i)} />
              </div>
            </section>
          ))}
          <button type="button" className="btn" style={{ marginTop: 16 }} onClick={() => setD((x) => ({ ...x, rules: [...x.rules, { ports: "", from: [{ kind: "creator", v: "" }] }] }))}>Add a rule</button>
          {d.orig && (
            <section className="card danger" style={{ marginTop: 24 }}><div className="card-head"><div><h2>Delete policy</h2><p>The Sandboxes it selects become unreachable to these callers at once.</p></div></div>
              <div className="card-body">{confirmDel
                ? <div className="row"><b>Delete {d.orig.ns}/{d.orig.name}?</b><button type="button" className="btn danger primary" disabled={!can.allowed || busy} onClick={remove}>Delete policy</button><button type="button" className="btn" onClick={() => setConfirmDel(false)}>Cancel</button></div>
                : <><button type="button" className="btn danger" disabled={!can.allowed} onClick={() => setConfirmDel(true)}>Delete {d.orig.name}</button><Refusal text={can.allowed ? "" : can.text} /></>}</div></section>
          )}
        </div>
        <aside className="stack editor-side">
          <section className="card" aria-live="polite">
            <div className="card-head"><div>
              <h2>{checkErr ? "Can't check it" : stale ? "Checking…" : problems || nameProblem ? plural(problems + (nameProblem && !errs("name").length ? 1 : 0), "problem") + " to fix" : "Ready to " + (d.orig ? "save" : "create")}</h2>
              <p>{checkErr || (warnN ? plural(warnN, "warning") + "." : "")}</p></div></div>
            {(loose.length > 0 || findings.length > 0) && <div className="card-body"><ul className="findings">
              {loose.map((m, i) => <li key={"i" + i}><span className="err">{m.message}</span><span className="code">{m.field}</span></li>)}
              {findings.map((f, i) => <li key={"f" + i}><span className={f.severity === "error" ? "err" : f.severity === "warning" ? "warnmsg" : "hint"}>{f.message}</span><span className="code">{f.code}</span></li>)}
            </ul></div>}
            <div className="card-body row">
              <button type="button" className="btn primary" disabled={!!problems || !!nameProblem || stale || !!checkErr || !can.allowed || busy} title={can.allowed ? undefined : can.text} onClick={save}>{busy ? "Saving…" : d.orig ? "Save changes" : "Create policy"}</button>
              <button type="button" className="btn" disabled={!check} onClick={() => check && copyText(check.yaml, toast)}>Copy YAML</button>
              <a className="btn" href="#ingress">Cancel</a>
            </div>
            {saveErr && <div className="card-body" style={{ paddingTop: 0 }}><p className="err" role="alert">{saveErr}</p></div>}
          </section>
          <section className="card"><div className="card-head"><div><h2>Result</h2></div></div><div className="card-body flush"><IngressTable pols={[obj]} showFrom={false} /></div></section>
          <section className="card"><details className="card-body"><summary>YAML</summary><pre className="code">{check?.yaml || "…"}</pre></details></section>
        </aside>
      </div>
    </>
  );
}
