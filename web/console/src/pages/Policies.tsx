import { useEffect, useState } from "react";
import { api, errorText } from "../api/client";
import type { EgressPolicy, PolicyItem } from "../api/types";
import { ErrorNote, Head, Loading, ModeTag, Seg } from "../components/bits";
import { ReachTable, secretKey } from "../components/Reach";
import { perm, useApp } from "../lib/app";
import { fmtN, key, plural, toYAML } from "../lib/format";
import { useAsync } from "../lib/hooks";
import { modeOf, selectorText } from "../lib/policy";
import { href } from "../lib/route";

export function Policies({ sel }: { sel?: { ns: string; name: string } }) {
  const { team } = useApp();
  const pols = useAsync(() => api.egressPolicies(team), [team], { poll: 15000 });
  const secrets = useAsync(() => api.credentials(team), [team]);
  const [pick, setPick] = useState<string | undefined>(sel ? sel.ns + "/" + sel.name : undefined);
  useEffect(() => { if (sel) setPick(sel.ns + "/" + sel.name); }, [sel?.ns, sel?.name]); // eslint-disable-line react-hooks/exhaustive-deps
  const items = pols.data || [];
  const cur = items.find((p) => key(p.object.metadata) === pick) || items[0];
  const teams = [...new Set(items.map((p) => p.object.metadata.namespace))];
  // Whether each Secret a policy names is usable by its Sandboxes, as far as the console can tell:
  // keyed "<policy namespace> <secret namespace>/<name>" (secretKey).
  const secretMap = new Map<string, boolean>();
  for (const s of secrets.data?.secrets || []) for (const u of s.usedBy || []) {
    const k = secretKey(u.policy.split("/")[0] || "", s.namespace, s.name);
    if (u.granted === false || (s.visible && !(s.exists && s.enabled))) secretMap.set(k, false);
    else if (s.visible && u.granted) secretMap.set(k, true);
  }

  return (
    <>
      <Head title="Egress Policies" sub="Each policy lists the hosts a group of Sandboxes may reach. Anything not listed is blocked."><a className="btn primary" href="#policy/new">New policy</a></Head>
      {pols.error && !pols.data ? <ErrorNote error={pols.error} retry={pols.reload} /> : !pols.data ? <Loading /> : !items.length ? (
        <section className="card"><div className="empty">No Egress Policies in {team || "any team"}. Sandboxes there can't reach anything, DNS included. <a href="#policy/new">Write one</a>.</div></section>
      ) : (
        <div className="pol-layout">
          <section className="card"><div className="card-body pol-nav">
            {teams.map((t) => (
              <div key={t}><h3>{t}</h3><ul>{items.filter((x) => x.object.metadata.namespace === t).map((x) => {
                const k = key(x.object.metadata);
                return <li key={k}><button type="button" aria-current={x === cur} onClick={() => { setPick(k); history.replaceState(null, "", href.policy(x.object.metadata.namespace, x.object.metadata.name)); }}>
                  <span>{x.object.metadata.name}</span>{(x.status.accepted !== "True" || modeOf(x.object) === "Audit") && <ModeTag status={x.status} mode={modeOf(x.object)} />}</button></li>;
              })}</ul></div>
            ))}
          </div></section>
          <div style={{ minWidth: 0 }}>{cur && <Detail key={key(cur.object.metadata)} item={cur} secrets={secretMap} reload={pols.reload} />}</div>
        </div>
      )}
    </>
  );
}

function Detail({ item, secrets, reload }: { item: PolicyItem<EgressPolicy>; secrets: Map<string, boolean>; reload: () => void }) {
  const { session, toast } = useApp();
  const p = item.object, st = item.status, ns = p.metadata.namespace;
  const [view, setView] = useState<"read" | "yaml">("read");
  const [ask, setAsk] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string>();
  const can = perm(session, ns, "writeEgressPolicy");
  const sel = selectorText(p.spec.sandboxSelector, ns);
  const mode = modeOf(p);

  // How many recent requests this policy recorded as would be blocked: read from the decision events.
  const recent = useAsync(() => (ask ? api.recentEvents({ namespace: ns, limit: 2000 }) : Promise.resolve({ items: [] })), [ask, ns]);
  const wouldBlock = (recent.data?.items || []).filter((e) => e.would_deny && e.policy?.namespace === ns && e.policy?.name === p.metadata.name).length;

  async function enforce() {
    setBusy(true); setErr(undefined);
    try {
      const next: EgressPolicy = JSON.parse(JSON.stringify(p));
      next.spec.enforcementMode = "Enforce";
      delete next.status;
      await api.updateEgress(next);
      toast(key(p.metadata) + " is enforced");
      setAsk(false); reload();
    } catch (e) { setErr(errorText(e)); }
    setBusy(false);
  }

  return (
    <>
      {ask && (
        <section className="card" style={{ marginBottom: 16, borderColor: "var(--sand)" }} role="alertdialog" aria-labelledby="enfTitle">
          <div className="card-head"><div><h2 id="enfTitle">Switch {p.metadata.name} to Enforce?</h2>
            <p>{recent.loading && !recent.data ? "Counting recent requests…" : wouldBlock ? `${plural(wouldBlock, "recent request was", "recent requests were")} recorded as would be blocked. They'll be blocked from now on.` : "Nothing was recorded as would be blocked recently."}{" "}
              Enforcing can also change decisions Audit never showed, where a less specific Enforce rule decided instead of this one.</p></div></div>
          <div className="card-body row"><button type="button" className="btn primary" disabled={busy} onClick={enforce}>{busy ? "Switching…" : "Switch to Enforce"}</button><button type="button" className="btn" onClick={() => setAsk(false)}>Cancel</button>
            {err && <span className="err" role="alert">{err}</span>}</div>
        </section>
      )}
      <section className="card">
        <div className="card-head">
          <div><h2 className="row" style={{ fontSize: 18, gap: 10 }}>{p.metadata.name}<ModeTag status={st} mode={mode} /></h2>
            <p>Applies to {sel.every ? sel.text : <>Sandboxes labelled <span className="mono">{sel.text}</span></>}: {item.selects ? plural(item.selects, "running Sandbox", "running Sandboxes") : "none running at the moment"}.</p></div>
          <div className="row">
            {can.allowed && mode === "Audit" && <button type="button" className="btn small" onClick={() => setAsk(true)}>Switch to Enforce</button>}
            <a className="btn small" href={href.editPolicy(ns, p.metadata.name)} title={can.allowed ? undefined : can.text}>{can.allowed ? "Edit" : "Open in editor"}</a>
          </div>
          <Seg label="View as" value={view} onChange={setView} options={[["read", "Summary"], ["yaml", "YAML"]]} />
        </div>
        {(st.accepted !== "True" || mode === "Audit" || st.source === "computed") && <div className="card-body">
          {st.accepted === "False" ? <div className="note bad"><b>Switched off: {st.reason === "Conflict" ? "it conflicts with another policy" : "it isn't valid"}</b><span>{st.message}</span><span className="muted">Until it's fixed, every host this policy names is blocked.</span></div>
            : st.accepted === "Unknown" ? <div className="note ok"><b>Not checked yet</b><span>{st.message || "boxe hasn't checked this version of the policy yet. Until it has, its Sandboxes keep the last accepted version."}</span></div>
            : mode === "Audit" ? <div className="note audit"><b>Audit</b><span>Its hosts are open. Requests outside its routes go through without credentials and are recorded as "would be blocked", so you can see what enforcing would break.</span></div>
            : null}
          {st.source === "computed" && <p className="hint" style={{ marginTop: st.accepted === "True" && mode !== "Audit" ? 0 : 8 }}>Checked by the console with the engine's own validation; boxe writes no status for it yet.</p>}
        </div>}
        <div className="card-body flush">
          {view === "yaml" ? <pre className="code" style={{ border: 0, borderRadius: "0 0 10px 10px" }}>{toYAML(stripStatus(p))}</pre>
            : <ReachTable pols={[{ object: p, status: st }]} showFrom={false} secrets={secrets} none={<div className="empty">This policy has no rules, so it allows nothing.</div>} />}
        </div>
      </section>
      {!can.allowed && <p className="muted" style={{ fontSize: "var(--s-1)", marginTop: 10 }}>{can.text}</p>}
      <p className="muted" style={{ fontSize: "var(--s-1)", marginTop: 10 }}>{fmtN((p.spec.rules || []).length)} {(p.spec.rules || []).length === 1 ? "rule" : "rules"}.</p>
    </>
  );
}

function stripStatus(p: EgressPolicy) {
  const { status: _s, ...rest } = p;
  const meta = { ...rest.metadata } as Record<string, unknown>;
  delete meta.managedFields;
  return { ...rest, metadata: meta };
}
