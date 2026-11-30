import { useEffect, useMemo, useState } from "react";
import { api, errorText } from "../api/client";
import type { RenderResult, TemplateItem, TemplateSpec } from "../api/types";
import { ErrorNote, Loading, Msgs, Refusal } from "../components/bits";
import { ReachTable } from "../components/Reach";
import { perm, prefill, useApp } from "../lib/app";
import { copyText, useAsync, useDebounced } from "../lib/hooks";
import { PROFILE } from "../lib/policy";
import { fmtN, plural, toYAML } from "../lib/format";
import { href } from "../lib/route";
import { tplInfo } from "./Templates";

type Form = {
  ns: string; name: string; description: string; profileMode: "existing" | "new"; profile: string; newProfile: string;
  image: string; memory: string; cpu: string; ports: string; docker: boolean; aws: boolean; region: string; env: string; readiness: string; warmPool: string;
};

const blank = (ns: string): Form => ({ ns, name: "", description: "", profileMode: "existing", profile: "", newProfile: "", image: "boxe/sandbox-base:dev",
  memory: "4Gi", cpu: "2", ports: "", docker: true, aws: false, region: "eu-west-1", env: "", readiness: "boxe-guest-ready", warmPool: "2" });

function fromSpec(s: TemplateSpec): Form {
  return { ns: s.namespace, name: s.name, description: s.description, profileMode: "existing", profile: s.profile, newProfile: "", image: s.image, memory: s.memory,
    cpu: s.cpu, ports: (s.ports || []).join(", "), docker: s.docker, aws: !!s.aws, region: s.aws?.region || "eu-west-1",
    env: (s.env || []).map((e) => `${e.name}=${e.value}`).join("\n"), readiness: (s.readiness || []).join(" "), warmPool: String(s.warmPool) };
}

const profileOf = (f: Form) => (f.profileMode === "new" ? f.newProfile.trim() : f.profile);

function toSpec(f: Form): TemplateSpec {
  return {
    namespace: f.ns, name: f.name, description: f.description, profile: profileOf(f), image: f.image.trim(), memory: f.memory, cpu: f.cpu,
    ports: f.ports.split(/[\s,]+/).filter(Boolean).map(Number),
    docker: f.docker, ...(f.aws ? { aws: { region: f.region } } : {}),
    env: f.env.split("\n").map((l) => l.trim()).filter(Boolean).map((l) => { const i = l.indexOf("="); return i < 0 ? { name: l, value: "" } : { name: l.slice(0, i).trim(), value: l.slice(i + 1).trim() }; }),
    readiness: f.readiness.trim().split(/\s+/).filter(Boolean),
    warmPool: f.warmPool.trim() === "" ? NaN : Number(f.warmPool),
  };
}

/** "spec.env[2].name" and "env" both belong to the env field. */
const where = (field: string) => field.replace(/^spec\./, "").split(/[.[]/)[0] || "";

const MEM = ["1Gi", "2Gi", "4Gi", "8Gi", "16Gi", "32Gi"];
const CPU = ["1", "2", "4", "8", "16"];
const REGIONS = ["eu-west-1", "eu-central-1", "us-east-1", "us-west-2", "ap-southeast-1"];
const withCur = (list: string[], v: string) => (v && !list.includes(v) ? [v, ...list] : list);

export function TemplateEditor({ ns, name }: { ns?: string; name?: string }) {
  const { session, team } = useApp();
  const editing = !!(ns && name);
  const tpls = useAsync(() => api.templates(ns || ""), [ns]);
  if (!editing) return <Editor item={null} initial={blank(team || session.namespaces.find((n) => perm(session, n, "writeTemplate").allowed) || session.namespaces[0] || "")} />;
  if (tpls.error) return <ErrorNote error={tpls.error} retry={tpls.reload} />;
  if (!tpls.data) return <Loading />;
  const item = tpls.data.find((t) => { const i = tplInfo(t); return i.namespace === ns && i.name === name; });
  if (!item) return <><div className="head"><div><h1>{name}</h1></div></div><ErrorNote error={`There's no template ${ns}/${name}.`} /></>;
  if (!item.spec) return <ReadOnly item={item} />;
  return <Editor item={item} initial={fromSpec(item.spec)} />;
}

function ReadOnly({ item }: { item: TemplateItem }) {
  const i = tplInfo(item);
  return (
    <>
      <div className="head"><div><h1>{i.name}</h1><p>A template is a kind of Sandbox. People claim Sandboxes from it without choosing anything else, so its label decides what they can reach.</p></div></div>
      <div className="note audit" style={{ marginBottom: 16 }}><b>Not written by the console</b><span>This template has no console form, so it can only be changed as YAML, with kubectl. Saving it from here would drop what the form can't show.</span></div>
      <section className="card"><div className="card-body"><pre className="code" style={{ maxHeight: "70vh", overflow: "auto" }}>{toYAML(item.template)}{item.warmPool ? "\n---\n" + toYAML(item.warmPool) : ""}</pre></div></section>
    </>
  );
}

function Editor({ item, initial }: { item: TemplateItem | null; initial: Form }) {
  const { session, toast } = useApp();
  const [f, setF] = useState<Form>(initial);
  const set = (p: Partial<Form>) => setF((x) => ({ ...x, ...p }));
  const [confirmDel, setConfirmDel] = useState(false);
  const [busy, setBusy] = useState(false);
  const [saveErr, setSaveErr] = useState<string>();
  const [render, setRender] = useState<RenderResult>();
  const [renderErr, setRenderErr] = useState<string>();
  const orig = item ? tplInfo(item) : null;
  const can = perm(session, f.ns, "writeTemplate");
  const spec = useMemo(() => toSpec(f), [f]);
  const dspec = useDebounced(spec, 300);

  const nsTpls = useAsync(() => api.templates(f.ns), [f.ns]);
  const nsPols = useAsync(() => api.egressPolicies(f.ns), [f.ns]);

  useEffect(() => {
    let live = true;
    api.renderTemplate(dspec).then((r) => { if (live) { setRender(r); setRenderErr(undefined); } }, (e) => { if (live) setRenderErr(errorText(e)); });
    return () => { live = false; };
  }, [dspec]);

  const prof = profileOf(f);
  const profiles = [...new Set([
    ...(nsTpls.data || []).map((t) => tplInfo(t).profile),
    ...(nsPols.data || []).map((p) => p.object.spec.sandboxSelector.matchLabels?.[PROFILE] || ""),
  ].filter(Boolean))].sort();
  // Which policies a label brings, as the gateway would select them.
  const reachQ = useAsync(() => (prof ? api.egressPoliciesSelecting(f.ns, { [PROFILE]: prof }) : Promise.resolve([])), [f.ns, prof]);
  const reach = reachQ.data || [];

  const invalid = render?.invalid || [];
  const warnings = render?.warnings || [];
  const E = (w: string) => invalid.filter((m) => where(m.field) === w).map((m) => m.message);
  const W = (w: string) => warnings.filter((m) => where(m.field) === w).map((m) => m.message);
  const known = new Set(["name", "namespace", "description", "profile", "image", "memory", "cpu", "ports", "env", "readiness", "warmPool", "aws", "docker"]);
  const otherE = invalid.filter((m) => !known.has(where(m.field)));
  const otherW = warnings.filter((m) => !known.has(where(m.field)));
  const stale = spec !== dspec || !render;
  const problems = invalid.length;
  const running = item?.running || 0;

  async function save() {
    setBusy(true); setSaveErr(undefined);
    try {
      if (item) await api.updateTemplate(spec); else await api.createTemplate(spec);
      toast((item ? "Saved " : "Created ") + f.ns + "/" + f.name);
      location.hash = href.template(f.ns, f.name);
    } catch (e) { setSaveErr(errorText(e)); setBusy(false); }
  }
  async function remove() {
    if (!orig) return;
    setBusy(true); setSaveErr(undefined);
    try { await api.deleteTemplate(orig.namespace, orig.name); toast("Deleted " + orig.namespace + "/" + orig.name); location.hash = "#templates"; }
    catch (e) { setSaveErr(errorText(e)); setBusy(false); }
  }

  return (
    <>
      <div className="head"><div><h1>{item ? "Edit " + f.name : "New template"}</h1><p>A template is a kind of Sandbox. People claim Sandboxes from it without choosing anything else, so its label decides what they can reach.</p></div></div>
      {!can.allowed && <div className="note bad" style={{ marginBottom: 16 }}><b>You can't write templates in {f.ns}</b><span>{can.text} Only platform admins and team leads can, because a template's label chooses its policies. You can still build one and copy its YAML.</span></div>}
      {item && running > 0 && <div className="note audit" style={{ marginBottom: 16 }}><b>{fmtN(running)} running {running === 1 ? "Sandbox uses" : "Sandboxes use"} this template</b><span>They keep what they started with. Changes apply to new Sandboxes, and the warm pool's VMs are replaced.</span></div>}
      <div className="editor">
        <div className="stack">
          <section className="card"><div className="card-head"><div><h2>Basics</h2></div></div><div className="card-body form">
            <div className="two">
              <div className="field"><label htmlFor="tNs">Team</label>
                <select className="input" id="tNs" value={f.ns} disabled={!!item} onChange={(e) => set({ ns: e.target.value, profile: "" })}>{session.namespaces.map((n) => <option key={n}>{n}</option>)}</select><Msgs errors={E("namespace")} /></div>
              <div className="field"><label htmlFor="tName">Name</label>
                <input className="input mono" id="tName" value={f.name} placeholder="pr-reviewer" disabled={!!item} autoComplete="off" spellCheck={false} aria-invalid={E("name").length > 0} onChange={(e) => set({ name: e.target.value.trim() })} />
                <Msgs errors={E("name")} warnings={W("name")} /></div>
            </div>
            <div className="field"><label htmlFor="tAbout">Description</label>
              <input className="input" id="tAbout" value={f.description} placeholder="What Sandboxes from it are for. Shown when people create one." autoComplete="off" onChange={(e) => set({ description: e.target.value })} /><Msgs errors={E("description")} /></div>
          </div></section>

          <section className="card"><div className="card-head"><div><h2>What it can reach</h2><p>Policies select Sandboxes by the label <span className="mono">{PROFILE}</span>. Pick the label, and the policies come with it.</p></div></div>
            <div className="card-body form">
              <div className="choices">
                <label className="choice"><input type="radio" name="tPm" checked={f.profileMode === "existing"} onChange={() => set({ profileMode: "existing" })} /><b>Use an existing label</b><span />
                  <span className="sub">{f.profileMode === "existing"
                    ? <select className="input" id="tProfile" style={{ marginTop: 6 }} value={f.profile} aria-label="Label" onChange={(e) => set({ profile: e.target.value })}><option value="">Choose</option>{withCur(profiles, f.profile).map((p) => <option key={p}>{p}</option>)}</select>
                    : "Shares its policies with the templates that already use it."}</span></label>
                <label className="choice"><input type="radio" name="tPm" checked={f.profileMode === "new"} onChange={() => set({ profileMode: "new" })} /><b>A new label</b><span />
                  <span className="sub">{f.profileMode === "new"
                    ? <input className="input mono" id="tNewProfile" value={f.newProfile} placeholder="pr-reviewer" style={{ marginTop: 6 }} aria-label="New label" autoComplete="off" spellCheck={false} onChange={(e) => set({ newProfile: e.target.value })} />
                    : "Starts with no policies, so no access until you write one."}</span></label>
              </div>
              <Msgs errors={E("profile")} warnings={W("profile")} />
            </div>
            <div className="card-body flush" style={{ borderTop: "1px solid var(--hair)" }}>
              {!prof ? <div className="empty">Choose a label to see what its Sandboxes can reach.</div>
                : <ReachTable pols={reach} />}
            </div>
            {prof && reachQ.data && !reach.length && <div className="card-foot"><a className="btn small" href="#policy/new" onClick={() => { prefill.policyProfile = { ns: f.ns, profile: prof }; }}>Create an Egress Policy for {prof}</a></div>}
          </section>

          <section className="card"><div className="card-head"><div><h2>The VM</h2></div></div><div className="card-body form">
            <div className="field"><label htmlFor="tImage">Image</label><input className="input mono" id="tImage" value={f.image} autoComplete="off" spellCheck={false} onChange={(e) => set({ image: e.target.value })} /><Msgs errors={E("image")} warnings={W("image")} /></div>
            <div className="two">
              <div className="field"><label htmlFor="tMem">Memory</label><select className="input" id="tMem" value={f.memory} onChange={(e) => set({ memory: e.target.value })}>{withCur(MEM, f.memory).map((m) => <option key={m}>{m}</option>)}</select><span className="hint">Required. The VM is sized from it.</span><Msgs errors={E("memory")} /></div>
              <div className="field"><label htmlFor="tCpu">vCPU</label><select className="input" id="tCpu" value={f.cpu} onChange={(e) => set({ cpu: e.target.value })}>{withCur(CPU, f.cpu).map((m) => <option key={m}>{m}</option>)}</select><Msgs errors={E("cpu")} /></div>
            </div>
            <div className="field"><label htmlFor="tPorts">Ports it serves</label><input className="input mono" id="tPorts" value={f.ports} placeholder="8080" autoComplete="off" onChange={(e) => set({ ports: e.target.value })} />
              <span className="hint">Only these can be reached, through the ingress gateway, by callers an Ingress Policy admits. Leave empty if nothing should connect to it.</span><Msgs errors={E("ports")} warnings={W("ports")} /></div>
            <label className="check"><input type="checkbox" checked={f.docker} onChange={(e) => set({ docker: e.target.checked })} /> Run Docker inside. Gives root inside the VM, never on the node.</label>
            <label className="check"><input type="checkbox" checked={f.aws} onChange={(e) => set({ aws: e.target.checked })} /> Use AWS SDKs. Sets placeholder keys; boxe signs requests on hosts an AWS rule allows.</label>
            {f.aws && <div className="field"><label htmlFor="tRegion">AWS region</label><select className="input" id="tRegion" value={f.region} onChange={(e) => set({ region: e.target.value })}>{withCur(REGIONS, f.region).map((r) => <option key={r}>{r}</option>)}</select><span className="hint">Match the region your AWS rules name.</span><Msgs errors={E("aws")} /></div>}
            <div className="field"><label htmlFor="tEnv">Environment variables</label>
              <textarea className="input mono" id="tEnv" rows={3} value={f.env} placeholder={"ANTHROPIC_API_KEY=placeholder\nLOG_LEVEL=info"} spellCheck={false} onChange={(e) => set({ env: e.target.value })} />
              <span className="hint">One NAME=value per line. For credentials, use a placeholder: boxe swaps it on the way out.</span><Msgs errors={E("env")} warnings={W("env")} /></div>
            <div className="field"><label htmlFor="tProbe">Ready when this command succeeds</label>
              <input className="input mono" id="tProbe" value={f.readiness} autoComplete="off" spellCheck={false} onChange={(e) => set({ readiness: e.target.value })} />
              <span className="hint">A command run inside the VM. The node can't open connections into a Sandbox, so HTTP and TCP checks aren't possible.</span><Msgs errors={E("readiness")} warnings={W("readiness")} /></div>
          </div></section>

          <section className="card"><div className="card-head"><div><h2>Warm pool</h2><p>VMs started ahead of time, so new Sandboxes are ready at once. They have no identity or access until claimed.</p></div></div><div className="card-body form">
            <div className="field"><label htmlFor="tWarm">Keep this many ready</label>
              <input className="input" id="tWarm" type="number" min={0} max={50} value={f.warmPool} style={{ maxWidth: 120 }} onChange={(e) => set({ warmPool: e.target.value })} />
              <span className="hint">0 means every new Sandbox starts cold, in a few seconds. Each warm VM holds {f.memory} of memory.</span><Msgs errors={E("warmPool")} warnings={W("warmPool")} /></div>
          </div></section>

          <section className="card"><details className="card-body"><summary>Set by boxe in every template</summary>
            <ul className="muted" style={{ fontSize: "var(--s-2)", margin: 0, paddingLeft: 18, display: "grid", gap: 4 }}>
              <li>The Kata runtime, so the Guest is a microVM.</li><li>Network policy left to boxe, which confines the Guest on the node.</li><li>No Kubernetes token inside the VM.</li>
              <li>Scheduled only on Sandbox nodes that are enforcing.</li><li>The trust bundle, joined from public roots and the boxe root, and the variables tools read it from.</li><li>An exec readiness probe.</li>
            </ul></details></section>

          {item && orig && (
            <section className="card danger"><div className="card-head"><div><h2>Delete template</h2><p>Its warm pool goes with it. Running Sandboxes keep running; nobody can claim new ones.</p></div></div>
              <div className="card-body">{confirmDel
                ? <div className="row"><b>Delete {orig.namespace}/{orig.name}?</b><button type="button" className="btn danger primary" disabled={!can.allowed || busy} onClick={remove}>Delete template</button><button type="button" className="btn" onClick={() => setConfirmDel(false)}>Cancel</button></div>
                : <><button type="button" className="btn danger" disabled={!can.allowed} onClick={() => setConfirmDel(true)}>Delete {orig.name}</button><Refusal text={can.allowed ? "" : can.text} /></>}</div></section>
          )}
        </div>
        <aside className="stack editor-side">
          <section className="card" aria-live="polite">
            <div className="card-head"><div><h2>{renderErr ? "Can't check it" : stale ? "Checking…" : problems ? plural(problems, "problem") + " to fix" : "Ready to " + (item ? "save" : "create")}</h2>
              <p>{renderErr ? renderErr : warnings.length ? plural(warnings.length, "warning") + "." : !stale && !problems ? `Creates a SandboxTemplate and a SandboxWarmPool in ${f.ns}.` : ""}</p></div></div>
            {(otherE.length > 0 || otherW.length > 0) && <div className="card-body"><ul className="findings">{otherE.map((m, i) => <li key={"e" + i}><span className="err">{m.message}</span><span className="code">{m.field}</span></li>)}{otherW.map((m, i) => <li key={"w" + i}><span className="warnmsg">{m.message}</span><span className="code">{m.field}</span></li>)}</ul></div>}
            <div className="card-body row">
              <button type="button" className="btn primary" disabled={!!problems || stale || !!renderErr || !can.allowed || busy} title={can.allowed ? undefined : can.text} onClick={save}>{busy ? "Saving…" : item ? "Save changes" : "Create template"}</button>
              <button type="button" className="btn" disabled={!render} onClick={() => render && copyText(render.yaml, toast)}>Copy YAML</button>
              <a className="btn" href="#templates">Cancel</a>
            </div>
            {saveErr && <div className="card-body" style={{ paddingTop: 0 }}><p className="err" role="alert">{saveErr}</p></div>}
          </section>
          <section className="card"><details className="card-body" open><summary>YAML</summary>
            <pre className="code" style={{ maxHeight: "60vh", overflow: "auto" }}>{render?.yaml || "…"}</pre></details></section>
        </aside>
      </div>
    </>
  );
}
