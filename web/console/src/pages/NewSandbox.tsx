import { useEffect, useState } from "react";
import { api, ApiError, errorText } from "../api/client";
import type { CreateSandbox, SandboxClass } from "../api/types";
import { Cli, ErrorNote, Loading } from "../components/bits";
import { ReachTable } from "../components/Reach";
import { perm, prefill, useApp } from "../lib/app";
import { allowedText, anyImage, defaultOnly, envClash, imageAllowed, LevelBadge } from "../lib/classes";
import { DNS_LABEL } from "../lib/format";
import { useAsync } from "../lib/hooks";
import { href } from "../lib/route";

type Env = { name: string; value: string };

/** What the server's refusal is about, in a sentence a person reads first. */
const REFUSAL: Record<string, string> = {
  ImageNotAllowed: "The class doesn't allow that image",
  ResourcesNotAllowed: "That size is outside the class's bounds",
  EnvNotAllowed: "A variable can't be set",
  PortsNotAllowed: "Check the ports",
  ClassNotFound: "That class doesn't exist",
  ClassNotAccepted: "The class isn't accepted",
  AlreadyExists: "That name is taken",
  Forbidden: "Not allowed",
  Invalid: "Check the form",
};

const QUANTITY = /^([0-9]+(\.[0-9]+)?|\.[0-9]+)(m|k|M|G|T|P|E|Ki|Mi|Gi|Ti|Pi|Ei)?$/;

// DECISION(P8.4): arguments are one per line, taken literally (no shell
// splitting, no quoting rules to learn); they replace the image's CMD, as
// boxectl sandbox create's arguments after -- do. The entrypoint is left to
// the command line (--entrypoint): the base image's own entrypoint should
// keep running unless someone means otherwise.
const argsOf = (text: string) => text.split("\n").map((l) => l.trim()).filter(Boolean);

/** The ports field: numbers separated by commas or spaces (Q216). */
const portsOf = (text: string) => text.split(/[\s,]+/).filter(Boolean);
function portsProblem(text: string): string {
  const ps = portsOf(text);
  if (ps.some((p) => !/^[0-9]+$/.test(p) || +p < 1 || +p > 65535)) return "Each port is a number from 1 to 65535.";
  if (new Set(ps.map(Number)).size !== ps.length) return "A port is listed twice.";
  if (ps.length > 16) return "At most 16 ports.";
  return "";
}

const shq = (s: string) => (/^[\w@%+=:,./-]+$/.test(s) ? s : "'" + s.replace(/'/g, "'\\''") + "'");

export function NewSandbox() {
  const { session, team, toast } = useApp();
  const pre = prefill.newClass?.split("/");
  const [ns, setNs] = useState(() => pre?.[0] || team || session.namespaces.find((n) => perm(session, n, "createSandbox").allowed) || session.namespaces[0] || "");
  const [cn, setCn] = useState(pre?.[1] || "");
  const [name, setName] = useState("");
  const [image, setImage] = useState("");
  const [env, setEnv] = useState<Env[]>([]);
  const [cpu, setCpu] = useState("");
  const [memory, setMemory] = useState("");
  const [args, setArgs] = useState("");
  const [portsText, setPortsText] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<ApiError | string>();
  useEffect(() => { prefill.newClass = undefined; }, []);

  const cls = useAsync(() => api.classes(ns), [ns]);
  const pols = useAsync(() => api.egressPolicies(ns), [ns]);
  const items = cls.data?.classes || [];
  const cur: SandboxClass | undefined = items.find((c) => c.name === cn) || items.find((c) => c.accepted !== "False") || items[0];
  useEffect(() => { if (cur && cur.name !== cn) setCn(cur.name); }, [cur, cn]);
  useEffect(() => { setErr(undefined); }, [ns, cn]);

  const can = perm(session, ns, "createSandbox");
  const portsErr = portsProblem(portsText);
  const ports = portsErr ? [] : portsOf(portsText).map(Number);
  const room = 63 - Math.max(0, ...ports.map((p) => String(p).length + 1));
  const nameProblem = !name ? "Enter a name."
    : !DNS_LABEL.test(name) ? "Use lowercase letters, numbers and hyphens. Start and end with a letter or number."
    : name.length > room ? `Keep it to ${room} characters so its web address fits.` : "";
  const img = image.trim();
  const imageWarn = cur && img && !imageAllowed(cur, img) ? `The class ${cur.name} allows ${allowedText(cur) === "default only" ? "only its default image" : "its default image and " + allowedText(cur)}.` : "";
  const envRows = env.map((e) => ({ ...e, name: e.name.trim() }));
  const envErrs = envRows.map((e, i) => (!e.name ? (e.value ? "Enter a name." : "")
    : !/^[!-<>-~]+$/.test(e.name) ? "A name is printable characters with no spaces or =."
    : envRows.findIndex((x) => x.name === e.name) !== i ? `${e.name} is listed twice.` : ""));
  const envWarns = envRows.map((e) => envClash(cur, e.name));
  const qErr = (v: string) => (v.trim() && !QUANTITY.test(v.trim()) ? "Write a quantity, like 2, 500m, 4Gi." : "");
  const fieldErr = err instanceof ApiError ? err.field : undefined;
  const blocked = !!nameProblem || !can.allowed || !cur || busy || cur.accepted === "False" || envErrs.some(Boolean) || !!qErr(cpu) || !!qErr(memory) || !!portsErr;

  const req: CreateSandbox | undefined = cur ? {
    namespace: ns, name, className: cur.name,
    ...(img && !defaultOnly(cur) ? { image: img } : {}),
    ...(envRows.some((e) => e.name) ? { env: envRows.filter((e) => e.name) } : {}),
    ...(cpu.trim() ? { cpu: cpu.trim() } : {}),
    ...(memory.trim() ? { memory: memory.trim() } : {}),
    ...(ports.length ? { ports } : {}),
    ...(argsOf(args).length ? { args: argsOf(args) } : {}),
  } : undefined;

  async function create() {
    if (blocked || !req) return;
    setBusy(true); setErr(undefined);
    try {
      await api.createSandbox(req);
      toast("Creating " + name);
      location.hash = href.sandbox(ns, name);
    } catch (e) { setErr(e instanceof ApiError ? e : errorText(e)); setBusy(false); }
  }

  const want = new Set((cur?.egressPolicies || []).map((p) => p.name.split("/").pop()));
  const reach = (pols.data || []).filter((p) => want.has(p.object.metadata.name));
  const cli = req ? ["boxectl sandbox create", name || "<name>", "--class", req.className, "-n", ns,
    ...(req.image ? ["--image", shq(req.image)] : []), ...(req.env || []).flatMap((e) => ["--env", shq(e.name + "=" + e.value)]),
    ...(req.cpu ? ["--cpu", req.cpu] : []), ...(req.memory ? ["--memory", req.memory] : []), ...(req.ports || []).flatMap((p) => ["--port", String(p)]), ...(req.args ? ["--", ...req.args.map(shq)] : [])].join(" ") : "";
  const at = (f: string) => (fieldErr === f && err instanceof ApiError ? <span className="err" role="alert">{err.message}</span> : null);
  const admission = err instanceof ApiError && err.message.startsWith("admission refused");

  return (
    <>
      <div className="head"><div><h1>New Sandbox</h1><p>Pick a class and a name. The class decides what the Sandbox can reach and how it runs; you can change its image, variables and size within the class's bounds, and choose the ports it serves.</p></div></div>
      <div className="grid2">
        <section className="card"><div className="card-body">
          <form className="form" onSubmit={(e) => { e.preventDefault(); void create(); }}>
            <div className="field"><label htmlFor="newNs">Team</label>
              <select className="input" id="newNs" value={ns} onChange={(e) => { setNs(e.target.value); setCn(""); }}>
                {session.namespaces.map((n) => <option key={n}>{n}</option>)}
              </select>
              {!can.allowed && <span className="err">{can.text} Ask a {ns} team lead.</span>}
            </div>
            <fieldset className="field" style={{ border: 0, padding: 0, margin: 0 }}><legend>Class</legend>
              {cls.error ? <ErrorNote error={cls.error} retry={cls.reload} /> : !cls.data ? <Loading /> : !items.length
                ? <p className="muted">There's no Sandbox Class you may use in {ns}. A platform admin grants a team the <span className="mono">use</span> verb on a class.</p> : (
                <div className="choices">{items.map((c) => (
                  <label className="choice" key={c.name}>
                    <input type="radio" name="cls" value={c.name} checked={c.name === cur?.name} onChange={() => setCn(c.name)} />
                    <b>{c.name}</b><span className="row" style={{ gap: 6 }}>{c.accepted === "False" && <span className="tag off" title={c.acceptedMessage}>Not accepted</span>}<LevelBadge c={c} /></span>
                    <span className="sub">{c.cpu} vCPU, {c.memory}{c.disk ? ", disk " + c.disk.split(" ")[0] : ""}. Image <span className="mono">{c.image}</span>{anyImage(c) ? " or any other" : defaultOnly(c) ? " only" : ""}.</span>
                  </label>
                ))}</div>
              )}
              {cls.data?.warnings.map((w, i) => <span className="warnmsg" key={i}>{w}</span>)}
              {at("className")}
            </fieldset>
            <div className="field"><label htmlFor="newName">Name</label>
              <input className="input mono" id="newName" value={name} spellCheck={false} autoComplete="off" aria-describedby="nameHint" aria-invalid={(!!nameProblem && !!name) || fieldErr === "name"}
                onChange={(e) => setName(e.target.value.trim())} />
              {nameProblem && name ? <span className="err" id="nameHint">{nameProblem}</span>
                : <span className="hint" id="nameHint">The name is the Sandbox's identity, and audit logs and cloud permissions refer to it.</span>}
              {at("name")}
            </div>
            {cur && <>
              <div className="field">{defaultOnly(cur) ? <span>Image</span> : <label htmlFor="newImage">Image</label>}
                {defaultOnly(cur) ? <span className="hint">This class runs only its default image, <span className="mono">{cur.image}</span>.</span> : <>
                  <input className="input mono" id="newImage" value={image} placeholder={cur.image} spellCheck={false} autoComplete="off" aria-invalid={fieldErr === "image"}
                    onChange={(e) => setImage(e.target.value)} />
                  {imageWarn ? <span className="warnmsg">{imageWarn} The server will refuse it.</span>
                    : <span className="hint">Leave empty for <span className="mono">{cur.image}</span>. {anyImage(cur) ? "The class allows any image." : "The class also allows " + allowedText(cur) + "."}</span>}
                </>}
                {at("image")}
              </div>
              <div className="two">
                <div className="field"><label htmlFor="newCpu">vCPU</label>
                  <input className="input mono" id="newCpu" value={cpu} placeholder={cur.cpu} spellCheck={false} autoComplete="off" aria-invalid={!!qErr(cpu) || fieldErr === "resources"} onChange={(e) => setCpu(e.target.value)} />
                  {qErr(cpu) ? <span className="err">{qErr(cpu)}</span> : <span className="hint">{cur.maxCPU === cur.cpu ? `At most ${cur.maxCPU}, the class's default.` : `At most ${cur.maxCPU}.`}</span>}</div>
                <div className="field"><label htmlFor="newMem">Memory</label>
                  <input className="input mono" id="newMem" value={memory} placeholder={cur.memory} spellCheck={false} autoComplete="off" aria-invalid={!!qErr(memory) || fieldErr === "resources"} onChange={(e) => setMemory(e.target.value)} />
                  {qErr(memory) ? <span className="err">{qErr(memory)}</span> : <span className="hint">{cur.maxMemory === cur.memory ? `At most ${cur.maxMemory}, the class's default.` : `At most ${cur.maxMemory}.`}</span>}</div>
              </div>
              {at("resources")}
              <fieldset className="field" style={{ border: 0, padding: 0, margin: 0 }}><legend>Environment variables</legend>
                {envRows.map((_, i) => (
                  <div key={i} style={{ display: "grid", gap: 4 }}>
                    <div className="envrow">
                      <input className="input mono" aria-label={`Variable ${i + 1} name`} placeholder="NAME" value={env[i]!.name} spellCheck={false} autoComplete="off" aria-invalid={!!envErrs[i] || !!envWarns[i]}
                        onChange={(ev) => setEnv(env.map((x, j) => (j === i ? { ...x, name: ev.target.value } : x)))} />
                      <input className="input mono" aria-label={`Variable ${i + 1} value`} placeholder="value" value={env[i]!.value} spellCheck={false} autoComplete="off"
                        onChange={(ev) => setEnv(env.map((x, j) => (j === i ? { ...x, value: ev.target.value } : x)))} />
                      <button type="button" className="btn small" aria-label={`Remove variable ${i + 1}`} onClick={() => setEnv(env.filter((_, j) => j !== i))}>Remove</button>
                    </div>
                    {envErrs[i] ? <span className="err">{envErrs[i]}</span> : envWarns[i] ? <span className="warnmsg">{envWarns[i]} The server will refuse it.</span> : null}
                  </div>
                ))}
                <div><button type="button" className="btn small" onClick={() => setEnv([...env, { name: "", value: "" }])}>Add a variable</button></div>
                <span className="hint">Values are inside the VM, where boxe assumes they are read. Put placeholders here and real credentials in an Egress Policy.{cur.env.length ? " The class sets " + cur.env.join(", ") + "." : ""}</span>
                {at("env")}
              </fieldset>
              <div className="field"><label htmlFor="newPorts">Ports</label>
                <input className="input mono" id="newPorts" value={portsText} placeholder="8080" spellCheck={false} autoComplete="off" aria-invalid={!!portsErr || fieldErr === "ports"}
                  onChange={(e) => setPortsText(e.target.value)} />
                {portsErr ? <span className="err">{portsErr}</span>
                  : <span className="hint">The TCP ports it serves, separated by commas. Only these can be reached through the ingress gateway, and only as an Ingress Policy allows. Leave empty and nothing can connect to it.</span>}
                {at("ports")}
              </div>
              <div className="field"><label htmlFor="newArgs">Arguments</label>
                <textarea className="input mono" id="newArgs" rows={3} value={args} spellCheck={false} placeholder={"sleep\ninfinity"} onChange={(e) => setArgs(e.target.value)} />
                <span className="hint">One per line, taken as written. They replace the image's default command (its CMD). Leave empty to keep it.</span>
              </div>
            </>}
            {err && (
              <div className="note bad" role="alert"><b>{err instanceof ApiError ? (admission ? "Admission refused it" : REFUSAL[err.reason] || "The Sandbox wasn't created") : "The Sandbox wasn't created"}</b>
                <span>{err instanceof ApiError ? (err.field ? "See the field above. " : "") + err.message : err}</span>
                {admission && <span>Your team may not be allowed to use the class {cur?.name}: a platform admin grants the <span className="mono">use</span> verb on it in {ns}.</span>}</div>
            )}
            <div className="row">
              <button type="submit" className="btn primary" disabled={blocked}>{busy ? "Creating…" : "Create Sandbox"}</button>
              <a className="btn" href="#sandboxes">Cancel</a>
            </div>
            <details><summary>Use the command line instead</summary>
              <Cli text={cli || `boxectl sandbox create <name> --class <class> -n ${ns}`} /></details>
          </form>
        </div></section>
        <section className="card" aria-live="polite">
          <div className="card-head"><div><h2>It will be able to reach</h2><p>From the Egress Policies in {ns} that select the class {cur?.name || ""}.</p></div></div>
          <div className="card-body flush">{pols.error ? <div className="card-body"><ErrorNote error={pols.error} /></div> : !pols.data || !cls.data ? <Loading /> : <ReachTable pols={reach} />}</div>
        </section>
      </div>
    </>
  );
}
