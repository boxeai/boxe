import { useState } from "react";
import { api } from "../api/client";
import { ErrorNote, Head, Loading, ModeTag } from "../components/bits";
import { IngressTable } from "../components/Reach";
import { perm, useApp } from "../lib/app";
import { fmtN, key } from "../lib/format";
import { useAsync } from "../lib/hooks";
import { selectorText } from "../lib/policy";
import { href } from "../lib/route";

export function IngressPolicies() {
  const { session, team } = useApp();
  const pols = useAsync(() => api.ingressPolicies(team), [team], { poll: 15000 });
  const [pick, setPick] = useState<string>();
  const items = pols.data || [];
  const cur = items.find((p) => key(p.object.metadata) === pick) || items[0];
  const teams = [...new Set(items.map((p) => p.object.metadata.namespace))];
  const domain = session.ingressDomain || "<ingress-domain>";

  return (
    <>
      <Head title="Ingress Policies" sub="Who may connect to which ports of a Sandbox. Nobody can unless a policy says so, and only through boxe's ingress gateway.">
        <a className="btn primary" href="#ingress/new">New policy</a>
      </Head>
      {pols.error && !pols.data ? <ErrorNote error={pols.error} retry={pols.reload} /> : !pols.data ? <Loading /> : !items.length ? (
        <section className="card"><div className="empty">No Ingress Policies in {team || "any team"}. Its Sandboxes can't be reached by anyone.</div></section>
      ) : (
        <div className="pol-layout">
          <section className="card"><div className="card-body pol-nav">
            {teams.map((t) => (
              <div key={t}><h3>{t}</h3><ul>{items.filter((x) => x.object.metadata.namespace === t).map((x) => (
                <li key={key(x.object.metadata)}><button type="button" aria-current={x === cur} onClick={() => setPick(key(x.object.metadata))}>
                  <span>{x.object.metadata.name}</span>{x.status.accepted !== "True" && <ModeTag status={x.status} />}</button></li>
              ))}</ul></div>
            ))}
          </div></section>
          {cur && (() => {
            const p = cur.object, ns = p.metadata.namespace, sel = selectorText(p.spec.sandboxSelector, ns);
            const can = perm(session, ns, "writeIngressPolicy");
            return (
              <section className="card">
                <div className="card-head"><div><h2 style={{ fontSize: "var(--s-5)", fontWeight: 900, letterSpacing: "-.02em" }}>{p.metadata.name}</h2>
                  <p>Applies to {sel.every ? sel.text : <>Sandboxes labelled <span className="mono">{sel.text}</span></>}: {fmtN(cur.selects)} running.</p></div>
                  <a className="btn small" href={href.ingress(ns, p.metadata.name)} title={can.allowed ? undefined : can.text}>{can.allowed ? "Edit" : "Open in editor"}</a></div>
                {cur.status.accepted === "False" && <div className="card-body"><div className="note bad"><b>Not accepted</b><span>{cur.status.message}</span><span className="muted">A policy that isn't accepted admits nobody.</span></div></div>}
                <div className="card-body flush"><IngressTable pols={[p]} showFrom={false} /></div>
                <div className="card-foot">Addresses look like <span className="mono">https://&lt;port&gt;-&lt;sandbox&gt;.{ns}.{domain}</span>. People sign in with the organisation's login; services use their certificate.</div>
              </section>
            );
          })()}
        </div>
      )}
    </>
  );
}
