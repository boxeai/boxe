import { useEffect, useState } from "react";
import { api, errorText } from "../api/client";
import type { Explanation, TemplateItem } from "../api/types";
import { Cli, Head, Mark, Steps } from "../components/bits";
import { prefill, useApp } from "../lib/app";
import { explainKind, explainSteps, verdictWord, whyExplain } from "../lib/decision";
import { useAsync, useDebounced } from "../lib/hooks";
import { PROFILE } from "../lib/policy";
import { tplInfo } from "./Templates";

const EXAMPLES = ["POST https://api.anthropic.com/v1/messages", "DELETE https://api.github.com/repos/acme/boxe", "GET https://registry.npmjs.org/left-pad", "GET http://169.254.169.254/latest/meta-data/", "TLS pinned.example.com:443"];

/** The boxe.dev/ labels a Sandbox from this template would carry. */
function templateLabels(t: TemplateItem): Record<string, string> {
  const pt = (t.template.spec as { podTemplate?: { metadata?: { labels?: Record<string, string> } } } | undefined)?.podTemplate;
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(pt?.metadata?.labels || {})) if (k.startsWith("boxe.dev/")) out[k] = v;
  if (t.spec?.profile) out[PROFILE] = t.spec.profile;
  return out;
}

const SYNTAX = /^(TLS\s+\S+|[A-Za-z]+\s+https?:\/\/\S+)$/;

export function TestRequest() {
  const { team } = useApp();
  const [as, setAs] = useState(prefill.testAs || "");
  const [line, setLine] = useState(prefill.testLine || "GET https://api.github.com/repos/acme/boxe/contents/README.md");
  const [x, setX] = useState<Explanation>();
  const [err, setErr] = useState<string>();
  useEffect(() => { prefill.testAs = undefined; prefill.testLine = undefined; }, []);

  const sbs = useAsync(() => api.sandboxes({ namespace: team, state: "Running", owner: "all", sort: "name", size: 100 }), [team]);
  const tpls = useAsync(() => api.templates(team), [team]);
  const running = sbs.data?.items || [];
  const templates = tpls.data || [];
  const choice = as || (running[0] ? `sb:${running[0].namespace}/${running[0].name}` : templates[0] ? `tp:${tplInfo(templates[0]).namespace}/${tplInfo(templates[0]).name}` : "");
  const [kind, ref] = [choice.slice(0, 3), choice.slice(3)];
  const [ns = "", name = ""] = ref.split("/");

  const sb = useAsync(() => (kind === "sb:" && ns ? api.sandbox(ns, name) : Promise.resolve(null)), [kind, ns, name]);
  const tpl = kind === "tp:" ? templates.find((t) => { const i = tplInfo(t); return i.namespace === ns && i.name === name; }) : undefined;
  const labels: Record<string, string> | undefined = kind === "sb:" ? (sb.data ? sb.data.labels || {} : undefined) : tpl ? templateLabels(tpl) : undefined;
  const dLine = useDebounced(line.trim(), 350);
  const syntaxOK = SYNTAX.test(dLine);
  const labelText = labels ? Object.entries(labels).map(([k, v]) => `${k}=${v}`).join(",") : "";

  useEffect(() => {
    if (!labels || !ns || !syntaxOK) { setX(undefined); return; }
    let live = true;
    setErr(undefined);
    api.explain({ namespace: ns, labels, request: dLine }).then((r) => { if (live) { setX(r); setErr(undefined); } }, (e) => { if (live) { setX(undefined); setErr(errorText(e)); } });
    return () => { live = false; };
  }, [ns, labelText, dLine, syntaxOK]); // eslint-disable-line react-hooks/exhaustive-deps

  const k = x ? explainKind(x) : undefined;
  return (
    <>
      <Head title="Test a request" sub="See whether a Sandbox would be allowed to make a request, and why, before you change a policy or create a Sandbox." />
      <div className="grid2" style={{ gridTemplateColumns: "minmax(0,2fr) minmax(0,3fr)" }}>
        <section className="card"><div className="card-body"><form className="form" onSubmit={(e) => e.preventDefault()}>
          <div className="field"><label htmlFor="testAs">As</label>
            <select className="input" id="testAs" value={choice} onChange={(e) => setAs(e.target.value)}>
              <optgroup label="A running Sandbox">
                {as.startsWith("sb:") && !running.some((s) => `sb:${s.namespace}/${s.name}` === as) && <option value={as}>{as.slice(3).split("/")[1]} ({as.slice(3).split("/")[0]})</option>}
                {running.map((s) => <option key={s.namespace + s.name} value={`sb:${s.namespace}/${s.name}`}>{s.name} ({s.namespace})</option>)}
              </optgroup>
              <optgroup label="A new Sandbox from a template">
                {templates.map((t) => { const i = tplInfo(t); return <option key={i.namespace + i.name} value={`tp:${i.namespace}/${i.name}`}>{i.name} ({i.namespace})</option>; })}
              </optgroup>
            </select>
            {labels && <span className="hint">In {ns}, labelled {labelText || "nothing"}.</span>}
          </div>
          <div className="field"><label htmlFor="testLine">Request</label>
            <input className="input mono" id="testLine" value={line} spellCheck={false} autoComplete="off" onChange={(e) => setLine(e.target.value)} />
            <span className="hint">A method and a URL. For an encrypted connection boxe doesn't open, use TLS host:port.</span></div>
          <div className="field"><span style={{ fontSize: "var(--s-2)", fontWeight: 700 }}>Examples</span>
            <div className="chips">{EXAMPLES.map((s) => <button type="button" className="chip" key={s} onClick={() => setLine(s)}>{s}</button>)}</div></div>
        </form></div></section>
        <section className="card" aria-live="polite"><div className="card-body" style={{ display: "grid", gap: 16 }}>
          {!choice ? <p className="muted">There's no running Sandbox or template to test as{team ? " in " + team : ""}.</p>
            : dLine && !syntaxOK ? <div className="note bad"><b>Check the request</b><span>Write a method and a URL, for example GET https://api.github.com/repos/acme/boxe, or TLS host:port.</span></div>
            : err ? <div className="note bad"><b>Check the request</b><span>{err}</span></div>
            : !x || !k ? <p className="muted" role="status">Deciding…</p>
            : <>
              <div className={"verdict " + k}><Mark kind={k} big /><h2>{verdictWord(k)}</h2></div>
              <p style={{ fontSize: "var(--s-4)", maxWidth: "56ch" }}>{whyExplain(x)}</p>
              <Steps steps={explainSteps(x)} />
              {x.notes.length > 0 && <ul className="muted" style={{ margin: 0, paddingLeft: 18, fontSize: "var(--s-2)" }}>{x.notes.map((n, i) => <li key={i}>{n}</li>)}</ul>}
              <details><summary>Details</summary><p className="hint" style={{ marginBottom: 8 }}>Reason <span className="mono">{x.reason}</span>{x.ruleRef ? <>, rule <span className="mono">{x.ruleRef}</span></> : null}, verdict <span className="mono">{x.verdict}</span>.</p></details>
              <details><summary>Run the same check from the command line</summary>
                <Cli text={`boxectl explain -f policies/ -n ${ns} -l ${labelText || "''"} ${x.request}`} />
                <p className="hint" style={{ marginTop: 6 }}>Checks the policy files you pass, offline.</p></details>
            </>}
        </div></section>
      </div>
    </>
  );
}
