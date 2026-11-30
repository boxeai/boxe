import { Fragment, useState } from "react";
import { api } from "../api/client";
import { Cli, ErrorNote, Head, Loading } from "../components/bits";
import { useApp } from "../lib/app";
import { useAsync } from "../lib/hooks";
import { href } from "../lib/route";

function pretty(json: string): string {
  try { return JSON.stringify(JSON.parse(json), null, 2); } catch { return json; }
}

export function CredentialsPage() {
  const { session, team } = useApp();
  const cr = useAsync(() => api.credentials(team), [team]);
  const [enableFor, setEnableFor] = useState<string>();
  const [roleArn, setRoleArn] = useState<string>();
  const c = cr.data;
  const role = c?.roles.find((r) => r.arn === roleArn) || c?.roles[0];

  return (
    <>
      <Head title="Credentials" sub="Real credentials never enter a Sandbox. boxe adds them to requests on the way out, only for rules that name them by credential URI (boxe-secret://…). Values are never shown here or logged." />
      {cr.error && !c ? <ErrorNote error={cr.error} retry={cr.reload} /> : !c ? <Loading /> : <>
        <section className="card">
          <div className="card-head"><div><h2>Secrets</h2><p>Policies name a Kubernetes Secret as <span className="mono">boxe-secret://k8s.boxe.dev/&lt;namespace&gt;/&lt;secret&gt;/&lt;key&gt;</span>. It is served only if a cluster admin granted the Sandbox's namespace the Secret's, and its owner labels it <span className="mono">boxe.dev/credential: "true"</span>. Being able to write policy doesn't make every Secret usable.</p></div></div>
          <div className="card-body flush wrap">
            {!c.secrets.length ? <div className="empty">No Secrets are labelled for boxe or named by a policy{team ? " in " + team : ""}.</div> : (
              <table className="tbl"><thead><tr><th>Secret</th><th>Namespace</th><th>Enabled for boxe</th><th>Used by</th><th /></tr></thead>
                <tbody>{c.secrets.map((s) => {
                  const k = s.namespace + "/" + s.name, used = s.usedBy || [];
                  return (
                    <Fragment key={k}>
                      <tr>
                        <td><span className="redact" aria-hidden="true" style={{ marginRight: 10 }} /><b className="mono">{s.name}</b></td><td>{s.namespace}</td>
                        <td>{!s.visible ? <span className="muted">Not visible to you</span> : !s.exists ? <span className="pill" style={{ color: "var(--glove)" }}>Missing</span> : s.enabled ? <span className="pill running">Enabled</span> : <span className="pill" style={{ color: "var(--glove)" }}>Not enabled</span>}</td>
                        <td>{used.length ? used.map((u, i) => (
                          <Fragment key={i}>{i ? <br /> : null}<a href={href.policy(u.policy.split("/")[0] || s.namespace, u.policy.split("/").pop() || u.policy)}>{u.policy}</a> rule {u.rule + 1}, <span className="mono">{u.header}</span> from key <span className="mono">{u.key}</span>
                            {u.granted === false && <span className="red"> (not granted: Sandboxes in {u.policy.split("/")[0]} may not read Secrets in {s.namespace})</span>}</Fragment>
                        )) : <span className="muted">No policy uses it</span>}</td>
                        <td style={{ textAlign: "right" }}>{s.visible && s.exists && !s.enabled ? <button type="button" className="btn small" aria-expanded={enableFor === k} onClick={() => setEnableFor(enableFor === k ? undefined : k)}>How to enable</button>
                          : s.visible && !s.exists ? <span className="muted" style={{ fontSize: "var(--s-1)" }}>Create it in Kubernetes</span> : null}</td>
                      </tr>
                      {enableFor === k && <tr><td colSpan={5} style={{ background: "var(--paper-2)" }}>
                        <p style={{ fontSize: "var(--s-2)", marginBottom: 8 }}>Enabling lets boxe serve this Secret to Sandboxes in every namespace a CredentialGrant grants {s.namespace}. Its owner runs:</p>
                        <Cli text={`kubectl label secret ${s.name} -n ${s.namespace} boxe.dev/credential=true`} /></td></tr>}
                    </Fragment>
                  );
                })}</tbody></table>
            )}
          </div>
        </section>
        <section className="card">
          <div className="card-head"><div><h2>Grants</h2><p>The Kubernetes provider's grant table, from the cluster's <span className="mono">CredentialGrant</span> objects: the namespaces whose labelled Secrets each namespace's Sandboxes may read. Nothing is granted by default, not even a namespace's own Secrets. Only cluster admins write CredentialGrants.</p></div></div>
          {!c.grants.readable ? <div className="empty">You can't read the CredentialGrants{c.grants.reason ? ": " + c.grants.reason : ""}. Whether a Secret is granted isn't shown.</div>
            : !Object.keys(c.grants.grants).length ? <div className="empty">No namespace {team ? "here " : ""}is granted any Secrets.</div>
            : <div className="card-body flush wrap"><table className="tbl"><thead><tr><th>Sandboxes in</th><th>May read Secrets in</th></tr></thead>
              <tbody>{Object.entries(c.grants.grants).sort(([a], [b]) => a.localeCompare(b)).map(([n, to]) => <tr key={n}><td>{n}</td><td>{to.join(", ") || <span className="muted">Nothing</span>}</td></tr>)}</tbody></table></div>}
        </section>
        <section className="card">
          <div className="card-head"><div><h2>AWS roles</h2><p>boxe signs AWS requests as these roles with short-lived credentials for each Sandbox. AWS checks the Sandbox's identity against the role's trust policy, so a policy can't borrow another team's role.</p></div></div>
          {c.roles.length && role ? <>
            <div className="card-body flush wrap"><table className="tbl"><thead><tr><th>Role</th><th>Team</th><th>Used by</th><th /></tr></thead>
              <tbody>{c.roles.map((r) => (
                <tr key={r.arn + r.namespace}><td className="mono">{r.arn}</td><td>{r.namespace}</td>
                  <td>{(r.usedBy || []).map((p, i) => <Fragment key={p}>{i ? ", " : ""}<a href={href.policy(r.namespace, p.split("/").pop() || p)}>{p.split("/").pop()}</a></Fragment>)}</td>
                  <td style={{ textAlign: "right" }}><button type="button" className="btn small" aria-pressed={r === role} onClick={() => setRoleArn(r.arn)}>Trust policy</button></td></tr>
              ))}</tbody></table></div>
            <div className="card-body" style={{ borderTop: "1px solid var(--hair)", display: "grid", gap: 10 }}>
              <p style={{ fontSize: "var(--s-2)" }}>Trust policy for <span className="mono">{role.arn.split("/").pop()}</span>. It accepts Sandboxes in {role.namespace} and nothing else. Narrow the <span className="mono">sub</span> to a name pattern if only some should use it.</p>
              <Cli text={pretty(role.trustPolicy)} />
              <p className="hint">{c.issuer ? <>Once per install, register {c.issuer} as an IAM OIDC provider. CloudTrail shows each Sandbox's name as the session name.</> : "This install doesn't publish an OIDC issuer, so AWS can't verify Sandbox Tokens yet."}</p>
            </div>
          </> : <div className="empty">No policy {team ? "in this team " : ""}signs AWS requests as a role.</div>}
        </section>
        {c.others.length > 0 && <section className="card">
          <div className="card-head"><div><h2>Other providers</h2><p>Credential URIs for providers the console can't check. The provider registered under the URI's host decides, by its own policy, whether a Sandbox may have it.</p></div></div>
          <div className="card-body flush wrap"><table className="tbl"><thead><tr><th>Credential URI</th><th>Provider</th><th>Used by</th></tr></thead>
            <tbody>{c.others.map((o) => <tr key={o.uri}><td className="mono">{o.uri}</td><td>{o.provider || <span className="muted">Not a credential URI</span>}</td>
              <td>{(o.usedBy || []).map((p, i) => <Fragment key={p}>{i ? ", " : ""}<a href={href.policy(p.split("/")[0] || "", p.split("/").pop() || p)}>{p}</a></Fragment>)}</td></tr>)}</tbody></table></div>
        </section>}
        <section className="card">
          <div className="card-head"><div><h2>Sandbox Tokens</h2><p>Short-lived tokens naming the calling Sandbox, added when one Sandbox calls another. They last 15 minutes, never enter the VM, and are checked by the ingress gateway against the target's Ingress Policy.</p></div></div>
          <div className="srow"><div><h3>Audience</h3></div><div className="val">{c.audience || session.ingressAudience || "Unknown"}</div></div>
          <div className="srow"><div><h3>Issuer</h3><p>Its signing keys are published so AWS and other parties can verify tokens.</p></div><div className="val">{c.issuer || "Not published"}</div></div>
        </section>
      </>}
    </>
  );
}
