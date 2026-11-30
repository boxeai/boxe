import { Fragment, useState } from "react";
import { api, errorText } from "../api/client";
import type { DecisionEvent, Explanation } from "../api/types";
import { eventKind, explainKind, explainLine, explainSteps, isDNS, verdictWord, whyEvent, whyExplain } from "../lib/decision";
import { prefill } from "../lib/app";
import { Steps } from "./bits";

/** Pretty JSON with the keys in the muted color; built as text nodes, never HTML. */
export function JsonBlock({ value }: { value: unknown }) {
  const lines = JSON.stringify(value, null, 2).split("\n");
  return (
    <pre className="code">{lines.map((l, i) => {
      const m = l.match(/^(\s*)("(?:[^"\\]|\\.)*")(:.*)$/);
      return <span key={i}>{m ? <>{m[1]}<span className="k">{m[2]}</span>{m[3]}</> : l}{"\n"}</span>;
    })}</pre>
  );
}

function CredNote({ e, sandboxName }: { e: DecisionEvent; sandboxName: string }) {
  const c = e.credential;
  if (!c) return null;
  if (c.type === "replaceHeaders" && c.headers) return (
    <div className="cred"><span className="redact" aria-hidden="true" /><span>
      {Object.entries(c.headers).map(([h, x], i) => (
        <Fragment key={h}>{i ? " " : ""}The VM sent a placeholder in <span className="mono">{h}</span>.{" "}
          {x.injected ? "boxe replaced it with" : "boxe would have used"}{" "}
          {x.credential_uri ? <span className="mono">{x.credential_uri}</span> : <>a Sandbox JWT{x.audience ? <> for <span className="mono">{x.audience}</span></> : null}</>}
          {x.failure ? <> (refused: <span className="mono">{x.failure}</span>)</> : null}.</Fragment>
      ))} The value never enters the VM or the logs.</span></div>
  );
  if (c.type === "resignAwsSigV4") return (
    <div className="cred"><span className="redact" aria-hidden="true" /><span>The VM signed with placeholder keys. boxe {c.injected === false ? "would have re-signed" : "re-signed"} with credentials from{" "}
      <span className="mono">{c.credential_uri}</span>{c.failure ? <> (refused: <span className="mono">{c.failure}</span>)</> : null}.</span></div>
  );
  if (c.type === "sandboxToken") return (
    <div className="cred"><span className="redact" aria-hidden="true" /><span>boxe attached a 15-minute token naming {sandboxName}{c.audience ? <>, audience <span className="mono">{c.audience}</span></> : null}. The receiving Sandbox's Ingress Policy decides whether to let it in.</span></div>
  );
  return null;
}

/** The expanded part of an activity row. */
export function EventDetail({ e, ns, name, labels }: { e: DecisionEvent; ns: string; name: string; labels: Record<string, string> }) {
  const line = explainLine(e);
  const [x, setX] = useState<Explanation>();
  const [err, setErr] = useState<string>();
  const [asked, setAsked] = useState(false);

  const load = () => {
    if (asked || !line) return;
    setAsked(true);
    api.explain({ namespace: ns, labels, request: line }).then(setX, (er) => setErr(errorText(er)));
  };
  const then = eventKind(e);
  const now = x ? explainKind(x) : undefined;

  return (
    <div className="detail" role="region" aria-label="Request details">
      <p className="lead">{whyEvent(e)}</p>
      <CredNote e={e} sandboxName={name} />
      {!isDNS(e) && (
        <details onToggle={(ev) => { if ((ev.currentTarget as HTMLDetailsElement).open) load(); }}>
          <summary>How boxe decided</summary>
          {!line ? <p className="muted">Only egress requests and connections can be explained. This {e.stage} decision is described by its log record below.</p>
            : err ? <p className="err">{err}</p>
            : !x ? <p className="muted" role="status">Asking boxe…</p>
            : <div aria-live="polite" style={{ display: "grid", gap: 10 }}>
              <p className="hint">Decided again now, against the cluster's current Egress Policies, with the same code as the Egress Gateway.</p>
              {now !== then && <div className="note audit"><b>Policies changed since</b><span>Made now, this request would be {verdictWord(now!).toLowerCase()}: {whyExplain(x)}</span></div>}
              <Steps steps={explainSteps(x)} />
              {x.notes.length > 0 && <ul className="muted" style={{ margin: 0, paddingLeft: 18, fontSize: "var(--s-2)" }}>{x.notes.map((n, i) => <li key={i}>{n}</li>)}</ul>}
              <p className="hint">Reason: <span className="mono">{e.reason}</span>{x.ruleRef ? <> · rule <span className="mono">{x.ruleRef}</span></> : null}</p>
            </div>}
        </details>
      )}
      <details><summary>Log record</summary><JsonBlock value={e} /></details>
      {line && <div className="row"><a className="btn small" href="#test" onClick={() => { prefill.testAs = `sb:${ns}/${name}`; prefill.testLine = line; }}>Test it with a change</a></div>}
    </div>
  );
}
