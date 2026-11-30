import { useEffect, useMemo, useState } from "react";
import { api, errorText } from "../api/client";
import type { CheckResult, Credentials, Explanation } from "../api/types";
import { ErrorNote, Loading, Mark, Msgs, Refusal, Seg } from "../components/bits";
import { perm, prefill, useApp } from "../lib/app";
import { explainKind, verdictWord, whyExplain } from "../lib/decision";
import { copyText, useAsync, useDebounced } from "../lib/hooks";
import { fmtN, plural } from "../lib/format";
import {
  effectsText, fieldWhere, k8sSecretOf, k8sURI, METHODS, newRule, PROFILE, policyForm, policyObject, selectorText, selLabels,
  type PolicyForm, type RuleForm,
} from "../lib/policy";
import { href } from "../lib/route";

export function PolicyEditor({ ns, name }: { ns?: string; name?: string }) {
  const { session, team } = useApp();
  const editing = !!(ns && name);
  const item = useAsync(() => (editing ? api.egressPolicy(ns!, name!) : Promise.resolve(null)), [ns, name]);
  if (editing && item.error) return <><div className="head"><div><h1>{name}</h1></div></div><ErrorNote error={item.error} retry={item.reload} /></>;
  if (editing && !item.data) return <Loading />;
  let initial: PolicyForm;
  if (item.data) initial = policyForm(item.data.object, item.data.object.metadata.namespace);
  else {
    const pp = prefill.policyProfile;
    prefill.policyProfile = undefined;
    const startNs = pp?.ns || team || session.namespaces.find((n) => perm(session, n, "writeEgressPolicy").allowed) || session.namespaces[0] || "";
    initial = policyForm(null, startNs);
    if (pp) { initial.profile = pp.profile; initial.name = pp.profile; }
  }
  return <Editor initial={initial} />;
}

function Editor({ initial }: { initial: PolicyForm }) {
  const { session, toast } = useApp();
  const [d, setD] = useState<PolicyForm>(initial);
  const set = (p: Partial<PolicyForm>) => setD((x) => ({ ...x, ...p }));
  const setRule = (i: number, p: Partial<RuleForm>) => setD((x) => ({ ...x, rules: x.rules.map((r, j) => (j === i ? { ...r, ...p } : r)) }));
  const [check, setCheck] = useState<CheckResult>();
  const [checkErr, setCheckErr] = useState<string>();
  const [tryLine, setTryLine] = useState("");
  const [tryRes, setTryRes] = useState<Explanation>();
  const [tryErr, setTryErr] = useState<string>();
  const [busy, setBusy] = useState(false);
  const [saveErr, setSaveErr] = useState<string>();
  const [confirmDel, setConfirmDel] = useState(false);
  const can = perm(session, d.ns, "writeEgressPolicy");

  const obj = useMemo(() => policyObject(d, session.ingressAudience), [d, session.ingressAudience]);
  const dobj = useDebounced(obj, 300);
  const original = d.orig ? { namespace: d.orig.ns, name: d.orig.name } : undefined;

  useEffect(() => {
    let live = true;
    api.checkEgress(dobj, original).then((r) => { if (live) { setCheck(r); setCheckErr(undefined); } }, (e) => { if (live) setCheckErr(errorText(e)); });
    return () => { live = false; };
  }, [dobj]); // eslint-disable-line react-hooks/exhaustive-deps

  const dTry = useDebounced(tryLine.trim(), 400);
  useEffect(() => {
    if (!dTry) { setTryRes(undefined); setTryErr(undefined); return; }
    let live = true;
    api.explain({ namespace: d.ns, labels: selLabels(d), request: dTry, draft: dobj }).then(
      (r) => { if (live) { setTryRes(r); setTryErr(undefined); } }, (e) => { if (live) { setTryRes(undefined); setTryErr(errorText(e)); } });
    return () => { live = false; };
  }, [dTry, dobj]); // eslint-disable-line react-hooks/exhaustive-deps

  // DECISION(P8.4): the profiles offered are the boxe.dev/profile labels of
  // the classes the user may use in the namespace, which are what set them.
  const classes = useAsync(() => api.classes(d.ns), [d.ns]);
  const creds = useAsync(() => api.credentials(d.ns), [d.ns]);
  const profiles = [...new Set((classes.data?.classes || []).map((c) => c.labels[PROFILE] || "").filter(Boolean))].sort();
  if (d.profile && !profiles.includes(d.profile)) profiles.unshift(d.profile);

  const invalid = check?.invalid || [];
  const findings = check?.findings || [];
  const errs = (w: string) => invalid.filter((m) => fieldWhere(m.field) === w).map((m) => m.message);
  const loose = invalid.filter((m) => !["name", "sel"].includes(fieldWhere(m.field)) && !/^r\d+$/.test(fieldWhere(m.field)));
  const problems = invalid.length + findings.filter((f) => f.severity === "error").length;
  const warnN = findings.filter((f) => f.severity === "warning").length;
  const stale = obj !== dobj || !check;
  const nameProblem = !d.orig && !d.name ? "Give the policy a name." : "";

  async function save() {
    setBusy(true); setSaveErr(undefined);
    try {
      const r = d.orig ? await api.updateEgress(obj) : await api.createEgress(obj);
      toast((d.orig ? "Saved " : "Created ") + r.object.metadata.namespace + "/" + r.object.metadata.name);
      location.hash = href.policy(r.object.metadata.namespace, r.object.metadata.name);
    } catch (e) { setSaveErr(errorText(e)); setBusy(false); }
  }
  async function remove() {
    if (!d.orig) return;
    setBusy(true); setSaveErr(undefined);
    try { await api.deleteEgress(d.orig.ns, d.orig.name); toast("Deleted " + d.orig.ns + "/" + d.orig.name); location.hash = "#policies"; }
    catch (e) { setSaveErr(errorText(e)); setBusy(false); }
  }
  const k = tryRes ? explainKind(tryRes) : undefined;

  return (
    <>
      <div className="head"><div><h1>{d.orig ? "Edit " + d.orig.name : "New Egress Policy"}</h1><p>A policy lists the hosts a group of Sandboxes may reach. Everything else stays blocked. New policies start in Audit so you can see what they'd block before enforcing.</p></div></div>
      {!can.allowed && <div className="note bad" style={{ marginBottom: 16 }}><b>You can't write policies in {d.ns}</b><span>{can.text} Team leads can. You can still build one here and copy its YAML.</span></div>}
      <div className="editor">
        <div className="stack">
          <section className="card"><div className="card-head"><div><h2>Basics</h2></div></div><div className="card-body form">
            <div className="two">
              <div className="field"><label htmlFor="dNs">Team</label>
                <select className="input" id="dNs" value={d.ns} disabled={!!d.orig} onChange={(e) => setD((x) => ({ ...x, ns: e.target.value, profile: "" }))}>
                  {session.namespaces.map((n) => <option key={n}>{n}</option>)}</select></div>
              <div className="field"><label htmlFor="dName">Name</label>
                <input className="input mono" id="dName" value={d.name} placeholder="coding-agent" disabled={!!d.orig} autoComplete="off" spellCheck={false} aria-invalid={errs("name").length > 0}
                  onChange={(e) => set({ name: e.target.value.trim() })} />
                <Msgs errors={errs("name").length ? errs("name") : nameProblem ? [nameProblem] : []} /></div>
            </div>
            <fieldset className="field" style={{ border: 0, margin: 0, padding: 0 }}><legend>Applies to</legend>
              <div className="choices">
                <label className="choice"><input type="radio" name="dSel" checked={d.sel === "profile"} onChange={() => set({ sel: "profile" })} /><b>Sandboxes of one kind</b><span />
                  <span className="sub">Selected by the label {PROFILE}, which Sandbox Classes set.
                    {d.sel === "profile" && <select className="input" id="dProfile" style={{ marginTop: 8 }} value={d.profile} aria-label="Profile" onChange={(e) => set({ profile: e.target.value })}>
                      <option value="">Choose a profile</option>{profiles.map((x) => <option key={x}>{x}</option>)}</select>}</span></label>
                <label className="choice"><input type="radio" name="dSel" checked={d.sel === "all"} onChange={() => set({ sel: "all" })} /><b>Every Sandbox in {d.ns}</b><span />
                  <span className="sub">A team-wide baseline. Watch for conflicts with narrower policies.</span></label>
                {d.custom && <label className="choice"><input type="radio" name="dSel" checked={d.sel === "custom"} onChange={() => set({ sel: "custom" })} /><b>As written</b><span />
                  <span className="sub mono">{selectorText(d.custom, d.ns).text}<br /><span style={{ fontFamily: "var(--f-text)" }}>A selector the form doesn't edit. It's kept as it is.</span></span></label>}
              </div>
              <Msgs errors={[...(d.sel === "profile" && !d.profile ? ["Choose which Sandboxes it applies to."] : []), ...errs("sel")]} />
            </fieldset>
            <fieldset className="field" style={{ border: 0, margin: 0, padding: 0 }}><legend>Mode</legend>
              <Seg label="Mode" value={d.mode} onChange={(m) => set({ mode: m })} options={[["Audit", "Audit"], ["Enforce", "Enforce"]]} />
              <span className="hint">{d.mode === "Audit" ? "Its hosts are open. Requests outside its routes go through without credentials and are recorded as would be blocked." : "Requests outside its routes are blocked."}</span>
            </fieldset>
          </div></section>

          {d.rules.map((r, i) => (
            <RuleCard key={i} r={r} i={i} ns={d.ns} creds={creds.data} errors={errs("r" + i)}
              onChange={(p) => setRule(i, p)} onRemove={() => setD((x) => ({ ...x, rules: x.rules.filter((_, j) => j !== i) }))} />
          ))}
          <button type="button" className="btn" style={{ marginTop: 16 }} onClick={() => setD((x) => ({ ...x, rules: [...x.rules, newRule()] }))}>Add a rule</button>
          {!d.rules.length && <span className="warnmsg" style={{ display: "block", marginTop: 8 }}>With no rules it allows nothing.</span>}

          {d.orig && (
            <section className="card danger" style={{ marginTop: 24 }}><div className="card-head"><div><h2>Delete policy</h2><p>Sandboxes it selects lose these hosts on their next request. A Sandbox with no policy left loses all access.</p></div></div>
              <div className="card-body">{confirmDel
                ? <div className="row"><b>Delete {d.orig.ns}/{d.orig.name}?</b><button type="button" className="btn danger primary" disabled={!can.allowed || busy} onClick={remove}>Delete policy</button><button type="button" className="btn" onClick={() => setConfirmDel(false)}>Cancel</button></div>
                : <><button type="button" className="btn danger" disabled={!can.allowed} onClick={() => setConfirmDel(true)}>Delete {d.orig.name}</button><Refusal text={can.allowed ? "" : can.text} /></>}</div></section>
          )}
        </div>

        <aside className="stack editor-side">
          <section className="card" aria-live="polite">
            <div className="card-head"><div>
              <h2>{checkErr ? "Can't check it" : stale ? "Checking…" : problems || nameProblem ? plural(problems + (nameProblem && !errs("name").length ? 1 : 0), "problem") + " to fix" : "Ready to " + (d.orig ? "save" : "create")}</h2>
              <p>{checkErr || (problems ? "Fix these before applying." : stale ? "" : `Checked against the cluster's other policies${d.mode === "Audit" ? "; it starts in Audit" : ""}.`)}{warnN ? ` ${plural(warnN, "warning")}.` : ""}</p>
            </div></div>
            {(loose.length > 0 || findings.length > 0) && (
              <div className="card-body"><ul className="findings">
                {loose.map((m, i) => <li key={"i" + i}><span className="err">{m.message}</span><span className="code">{m.field}</span></li>)}
                {findings.map((f, i) => <li key={"f" + i}><span className={f.severity === "error" ? "err" : f.severity === "warning" ? "warnmsg" : "hint"}>{f.message}</span><span className="code">{f.code}</span></li>)}
              </ul></div>
            )}
            <div className="card-body row">
              <button type="button" className="btn primary" disabled={!!problems || !!nameProblem || stale || !!checkErr || !can.allowed || busy} title={can.allowed ? undefined : can.text} onClick={save}>{busy ? "Saving…" : d.orig ? "Save changes" : "Create policy"}</button>
              <button type="button" className="btn" disabled={!check} onClick={() => check && copyText(check.yaml, toast)}>Copy YAML</button>
              <a className="btn" href="#policies">Cancel</a>
            </div>
            {saveErr && <div className="card-body" style={{ paddingTop: 0 }}><p className="err" role="alert">{saveErr}</p></div>}
          </section>
          <section className="card">
            <div className="card-head"><div><h2>Try it</h2><p>Decide a request with this draft in place of the saved policy.</p></div></div>
            <div className="card-body form" style={{ gap: 10 }} aria-live="polite">
              <label className="sr" htmlFor="dTry">Request to try</label>
              <input className="input mono" id="dTry" value={tryLine} placeholder="GET https://api.github.com/repos/acme/boxe" autoComplete="off" spellCheck={false} onChange={(e) => setTryLine(e.target.value)} />
              {tryErr && <span className="err">{tryErr}</span>}
              {tryRes && k && <>
                <div className="row" style={{ gap: 10 }}><Mark kind={k} /><b className={k === "deny" ? "red" : ""}>{verdictWord(k)}</b></div>
                <p style={{ fontSize: "var(--s-2)" }}>{whyExplain(tryRes)}</p>
                <span className="hint">As a Sandbox in {d.ns}{Object.keys(selLabels(d)).length ? " labelled " + Object.entries(selLabels(d)).map(([a, b]) => a + "=" + b).join(", ") : ""}.</span>
              </>}
            </div>
          </section>
          <section className="card"><details className="card-body"><summary>YAML</summary><pre className="code">{check?.yaml || "…"}</pre></details></section>
          {d.rules.length > 0 && <p className="hint">{fmtN(d.rules.length)} {d.rules.length === 1 ? "rule" : "rules"}.</p>}
        </aside>
      </div>
    </>
  );
}

/** Why a k8s.boxe.dev URI would be refused for Sandboxes in ns, as far as the console can tell. */
function uriProblem(uri: string, ns: string, creds?: Credentials): string {
  const ref = k8sSecretOf(uri);
  if (!ref || !creds) return "";
  const sec = creds.secrets.find((s) => s.namespace === ref.namespace && s.name === ref.name);
  if (creds.grants.readable && !(creds.grants.grants[ns] || []).includes(ref.namespace))
    return `The grant table doesn't let Sandboxes in ${ns} read Secrets in ${ref.namespace}, so requests are refused until a cluster admin adds the grant.`;
  if (sec?.visible && !sec.exists) return `Secret ${ref.namespace}/${ref.name} doesn't exist.`;
  if (sec?.exists && !sec.enabled) return `Secret ${ref.namespace}/${ref.name} isn't enabled for boxe. Its owner adds the label boxe.dev/credential: "true", or requests are refused.`;
  return "";
}

function RuleCard({ r, i, ns, creds, errors, onChange, onRemove }: {
  r: RuleForm; i: number; ns: string; creds?: Credentials; errors: string[];
  onChange: (p: Partial<RuleForm>) => void; onRemove: () => void;
}) {
  const id = "r" + i + "-";
  const setRoute = (j: number, p: Partial<RuleForm["routes"][number]>) => onChange({ routes: r.routes.map((rt, k) => (k === j ? { ...rt, ...p } : rt)) });
  const setCred = (p: Partial<RuleForm["cred"]>) => onChange({ cred: { ...r.cred, ...p } });
  const problem = r.cred.kind === "header" && !r.cred.keep ? uriProblem(r.cred.uri, ns, creds) : "";
  // Suggestions: the labelled Secrets the console can see; the key is the user's to add.
  const suggest = (creds?.secrets || []).filter((s) => s.exists && s.enabled).map((s) => k8sURI(s.namespace, s.name, ""));
  return (
    <section className="card rulecard">
      <div className="card-head"><div><h2>Rule {i + 1}</h2></div><button type="button" className="btn small" aria-label={`Remove rule ${i + 1}`} onClick={onRemove}>Remove</button></div>
      <div className="card-body form">
        <div className="field"><label htmlFor={id + "type"}>Traffic</label>
          <select className="input" id={id + "type"} value={r.type} onChange={(e) => {
            const t = e.target.value as RuleForm["type"];
            onChange({ type: t, ...(t === "tlsPassthrough" ? { cred: { ...r.cred, kind: "none" }, ports: r.ports || "443" } : {}) });
          }}>
            <option value="https">HTTPS, inspected: match methods and paths, add credentials</option>
            <option value="tlsPassthrough">TLS, passed through unopened: for clients that pin certificates</option>
            <option value="http">Plain HTTP, inspected</option>
          </select></div>
        <div className="field"><label htmlFor={id + "hosts"}>Hosts</label>
          <input className="input mono" id={id + "hosts"} value={r.hosts} placeholder="api.github.com, *.example.com" autoComplete="off" spellCheck={false} onChange={(e) => onChange({ hosts: e.target.value })} />
          <span className="hint">Separate with commas. *.name matches one label, so *.github.com covers api.github.com but not a.b.github.com.</span></div>
        <div className="field"><label htmlFor={id + "ports"}>Ports</label>
          <input className="input mono" id={id + "ports"} value={r.ports} placeholder={r.type === "http" ? "80" : "443"} autoComplete="off" onChange={(e) => onChange({ ports: e.target.value })} />
          {r.type !== "tlsPassthrough" && <span className="hint">Leave empty for {r.type === "http" ? "80" : "443"}.</span>}</div>
        {r.type !== "tlsPassthrough" && <>
          <fieldset className="field" style={{ border: 0, margin: 0, padding: 0 }}><legend>Requests</legend>
            <Seg label={`Requests for rule ${i + 1}`} value={r.routesMode} onChange={(m) => onChange({ routesMode: m })} options={[["some", "Only these"], ["any", "Any request"]]} />
            {r.routesMode === "some" && <>
              {r.routes.map((rt, j) => (
                <div className="route-ed" key={j}>
                  <div className="methods" role="group" aria-label={`Methods for route ${j + 1}`}>
                    {METHODS.map((m) => <label className="mchip" key={m}><input type="checkbox" checked={rt.methods.includes(m)}
                      onChange={(e) => setRoute(j, { methods: e.target.checked ? [...rt.methods, m] : rt.methods.filter((x) => x !== m) })} />{m}</label>)}
                  </div>
                  <textarea className="input mono" id={id + "p" + j} rows={2} value={rt.paths} aria-label={`Paths for route ${j + 1}`} placeholder="/repos/acme/*  (one per line; empty means any path)" spellCheck={false}
                    onChange={(e) => setRoute(j, { paths: e.target.value })} />
                  {r.routes.length > 1 && <button type="button" className="link" style={{ fontSize: "var(--s-1)", justifySelf: "start" }} onClick={() => onChange({ routes: r.routes.filter((_, k) => k !== j) })}>Remove route</button>}
                </div>
              ))}
              <button type="button" className="link" style={{ fontSize: "var(--s-2)", justifySelf: "start" }} onClick={() => onChange({ routes: [...r.routes, { methods: ["GET"], paths: "" }] })}>Add a route</button>
              {!r.routes.length && <span className="warnmsg">No routes: this rule allows no request at all.</span>}
              <span className="hint">* matches one path segment, ** the rest of the path. Paths with encoded slashes or dot segments are always refused.</span>
            </>}
          </fieldset>
          <div className="field"><label htmlFor={id + "ck"}>Credential</label>
            <select className="input" id={id + "ck"} value={r.cred.kind} onChange={(e) => setCred({ kind: e.target.value as RuleForm["cred"]["kind"], keep: undefined })}>
              <option value="none">None</option>
              <option value="header">A header, filled from a credential URI</option>
              <option value="aws">AWS: sign as an IAM role</option>
              <option value="token">Sandbox Token, for calling another Sandbox</option>
            </select>
            {r.cred.keep ? <span className="hint">{effectsText(r.cred.keep)}. The form keeps this as it is; edit the YAML to change it.</span> : <>
            {r.cred.kind === "header" && <>
              <div className="three">
                <div className="field"><label htmlFor={id + "cn"}>Header</label><input className="input mono" id={id + "cn"} value={r.cred.name} autoComplete="off" onChange={(e) => setCred({ name: e.target.value })} /></div>
                <div className="field"><label htmlFor={id + "cp"}>Prefix</label><input className="input mono" id={id + "cp"} value={r.cred.prefix} autoComplete="off" onChange={(e) => setCred({ prefix: e.target.value })} /></div>
              </div>
              <div className="field"><label htmlFor={id + "cu"}>Credential URI</label>
                <input className="input mono" id={id + "cu"} value={r.cred.uri} list={id + "cul"} placeholder={k8sURI(ns, "<secret>", "<key>")} autoComplete="off" spellCheck={false} onChange={(e) => setCred({ uri: e.target.value })} />
                <datalist id={id + "cul"}>{suggest.map((u) => <option key={u} value={u} />)}</datalist></div>
              <span className="hint">The Sandbox sends a placeholder in this header; boxe replaces it. For a Kubernetes Secret: <span className="mono">boxe-secret://k8s.boxe.dev/&lt;namespace&gt;/&lt;secret&gt;/&lt;key&gt;</span>, served only if a cluster admin granted {ns} that namespace and the Secret is labelled for boxe.</span>
              {problem && <span className="warnmsg">{problem}</span>}
            </>}
            {r.cred.kind === "aws" && <>
              <input className="input mono" id={id + "role"} value={r.cred.role} placeholder="arn:aws:iam::123456789012:role/name" aria-label="IAM role ARN" autoComplete="off" spellCheck={false} onChange={(e) => setCred({ role: e.target.value })} />
              <span className="hint">Written as <span className="mono">boxe-secret://aws.boxe.dev/role/&lt;ARN&gt;</span>. The role's trust policy must accept this Team's Sandboxes from the boxe issuer. Credentials shows it.</span>
            </>}
            </>}
            {r.cred.kind === "token" && <span className="hint">boxe attaches a short-lived token naming the calling Sandbox. Hosts must be Sandbox addresses in {ns}.</span>}
          </div>
        </>}
        <Msgs errors={errors} />
      </div>
    </section>
  );
}

