import { Fragment, type ReactNode } from "react";
import type { CallerSelector, Effects, EgressPolicy, IngressPolicy, PolicyStatus } from "../api/types";
import { awsRoleOf, k8sSecretOf, modeOf, ruleOf, selectorText } from "../lib/policy";
import { href } from "../lib/route";
import { shortCreator } from "../lib/format";
import { Host } from "./bits";

export type PolicyRef = { object: EgressPolicy; status?: PolicyStatus };

function whatAllowed(type: string, routes: { methods: string[]; paths?: string[] }[] | null | undefined): ReactNode {
  if (type === "tlsPassthrough") return "Encrypted connections, unopened";
  if (routes == null) return type === "http" ? "Any request, in cleartext" : "Any request";
  if (!routes.length) return "Nothing";
  return routes.map((rt, i) => (
    <Fragment key={i}>{i ? <br /> : null}{rt.methods.join(", ")}{" "}
      {rt.paths?.length ? rt.paths.map((p, j) => <Fragment key={j}>{j ? ", " : ""}<span className="mono">{p}</span></Fragment>) : "on any path"}
    </Fragment>
  ));
}

/** The key of ReachTable's secrets map: whether Sandboxes selected by a policy in ns can use the Secret. */
export const secretKey = (ns: string, secretNs: string, name: string) => ns + " " + secretNs + "/" + name;

function credText(e: Effects | undefined, ns: string, secrets?: Map<string, boolean>): ReactNode {
  if (!e) return <span className="muted">None</span>;
  if (e.replaceHeaders?.length) return e.replaceHeaders.map((h, i) => {
    const ref = k8sSecretOf(h.credentialUri);
    const on = ref ? secrets?.get(secretKey(ns, ref.namespace, ref.name)) : undefined;
    return (
      <Fragment key={i}>{i ? <br /> : null}{h.header}{" "}
        {h.sandboxJwt ? <>: a Sandbox JWT for <span className="mono">{h.sandboxJwt.audiences.join(", ")}</span></>
          : ref ? <>from <span className="mono">{ref.namespace}/{ref.name}</span>{ref.key ? <> key <span className="mono">{ref.key}</span></> : null}{on === false && <span className="red"> (not usable)</span>}</>
          : <>from <span className="mono">{h.credentialUri}</span></>}
      </Fragment>
    );
  });
  if (e.resignAwsSigV4) {
    const arn = awsRoleOf(e.resignAwsSigV4.credentialUri);
    const ref = k8sSecretOf(e.resignAwsSigV4.credentialUri);
    return arn !== null ? <>AWS role <span className="mono">{arn.split("/").pop()}</span></>
      : <>AWS keys from <span className="mono">{ref ? ref.namespace + "/" + ref.name : e.resignAwsSigV4.credentialUri}</span></>;
  }
  if (e.sandboxToken) return "Sandbox Token";
  return "";
}

/** What Sandboxes selected by these policies can reach. */
export function ReachTable({ pols, showFrom = true, secrets, none }: { pols: PolicyRef[]; showFrom?: boolean; secrets?: Map<string, boolean>; none?: ReactNode }) {
  if (!pols.length) return none ? <>{none}</> : <div className="note bad"><b>It can't reach anything</b><span>No Egress Policy selects it, so even DNS lookups fail.</span></div>;
  const rows: { h: string; type: string; body: ReturnType<typeof ruleOf>["body"]; p: EgressPolicy; off: boolean }[] = [];
  for (const { object: p, status } of pols) {
    for (const r of p.spec.rules || []) {
      const { type, body } = ruleOf(r);
      for (const h of body.hosts) rows.push({ h, type, body, p, off: status?.accepted === "False" });
    }
  }
  return (
    <div className="wrap"><table className="reach">
      <thead><tr><th>Host</th><th>What's allowed</th><th>Credential added</th>{showFrom && <th className="c-from">From policy</th>}</tr></thead>
      <tbody>
        {rows.map((x, i) => {
          const ports = x.body.ports?.length && !(x.body.ports.length === 1 && x.body.ports[0] === (x.type === "http" ? 80 : 443)) ? ":" + x.body.ports.join(",") : "";
          return (
            <tr key={i} className={x.off ? "off" : ""}>
              <td className="hostc"><Host h={x.h + ports} /></td>
              <td>{x.off ? <span className="red">Nothing: the policy is switched off by a conflict</span> : whatAllowed(x.type, x.body.routes)}
                {modeOf(x.p) === "Audit" && !x.off && <div className="muted" style={{ fontSize: "var(--s-1)" }}>Audit: other requests pass, without credentials, and are recorded</div>}</td>
              <td>{x.off ? "" : credText(x.body.effects, x.p.metadata.namespace, secrets)}</td>
              {showFrom && <td className="c-from"><a href={href.policy(x.p.metadata.namespace, x.p.metadata.name)}>{x.p.metadata.name}</a></td>}
            </tr>
          );
        })}
        <tr className="rest"><td className="hostc" style={{ fontFamily: "inherit", fontWeight: 600 }}>Everything else</td><td colSpan={showFrom ? 3 : 2}>Blocked, including DNS lookups</td></tr>
      </tbody>
    </table></div>
  );
}

function fromText(f: CallerSelector, ns: string, creator?: string): ReactNode {
  if (f.groups) return <>People in {f.groups.map((g, i) => <Fragment key={i}>{i ? ", " : ""}<span className="mono">{g}</span></Fragment>)}</>;
  if (f.emails) return <>People: {f.emails.join(", ")}</>;
  if (f.spiffeIDs) return <>Services: {f.spiffeIDs.map((x, i) => <Fragment key={i}>{i ? ", " : ""}<span className="mono">{x}</span></Fragment>)}</>;
  if (f.sandboxes) {
    const s = selectorText(f.sandboxes, ns);
    return s.every ? <>Every Sandbox in {ns}, by Sandbox Token</> : <>Sandboxes labelled <span className="mono">{s.text}</span>, by Sandbox Token</>;
  }
  return creator ? <>Its creator ({shortCreator(creator)})</> : "Whoever created the Sandbox";
}

/** Who may connect to which ports, from these Ingress Policies. */
export function IngressTable({ pols, creator, showFrom = true, linkOf }: { pols: IngressPolicy[]; creator?: string; showFrom?: boolean; linkOf?: (p: IngressPolicy) => string }) {
  const rows: { port: number; f: CallerSelector; p: IngressPolicy }[] = [];
  pols.forEach((p) => p.spec.rules.forEach((r) => r.ports.forEach((port) => r.from.forEach((f) => rows.push({ port, f, p })))));
  if (!rows.length) return <div className="empty">{pols.length ? "These policies admit nobody." : "No Ingress Policy selects it, so nobody can reach it."}</div>;
  rows.sort((a, b) => a.port - b.port);
  return (
    <div className="wrap"><table className="reach">
      <thead><tr><th>Port</th><th>Who can connect</th>{showFrom && <th className="c-from">From policy</th>}</tr></thead>
      <tbody>
        {rows.map((x, i) => (
          <tr key={i}><td className="hostc">{Number.isFinite(x.port) ? x.port : "?"}</td><td>{fromText(x.f, x.p.metadata.namespace, creator)}</td>
            {showFrom && <td className="c-from"><a href={linkOf ? linkOf(x.p) : "#ingress"}>{x.p.metadata.name}</a></td>}</tr>
        ))}
        <tr className="rest"><td className="hostc" style={{ fontFamily: "inherit", fontWeight: 600 }}>Anyone else</td><td colSpan={showFrom ? 2 : 1}>Refused with the same answer as a Sandbox that doesn't exist</td></tr>
      </tbody>
    </table></div>
  );
}
