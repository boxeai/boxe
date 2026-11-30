import { useState } from "react";
import { api } from "../api/client";
import type { TemplateItem } from "../api/types";
import { ErrorNote, Head, Loading, PolicyLinks } from "../components/bits";
import { perm, prefill, useApp } from "../lib/app";
import { fmtN, toYAML } from "../lib/format";
import { useAsync } from "../lib/hooks";
import { PROFILE } from "../lib/policy";
import { href } from "../lib/route";

type Info = { namespace: string; name: string; description: string; profile: string; image: string; memory: string; cpu: string; ports: number[]; warmTarget: number };

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const dig = (o: any, ...path: (string | number)[]): any => path.reduce((x, k) => (x == null ? undefined : x[k]), o);

/** What the page shows of a template: its console spec, or read from the object. */
export function tplInfo(t: TemplateItem): Info {
  if (t.spec) {
    return { namespace: t.spec.namespace, name: t.spec.name, description: t.spec.description, profile: t.spec.profile, image: t.spec.image,
      memory: t.spec.memory, cpu: t.spec.cpu, ports: t.spec.ports || [], warmTarget: t.spec.warmPool };
  }
  const o = t.template;
  const c = dig(o, "spec", "podTemplate", "spec", "containers", 0);
  return {
    namespace: o.metadata?.namespace || "", name: o.metadata?.name || "",
    description: dig(o, "metadata", "annotations", "boxe.dev/description") || "",
    profile: dig(o, "spec", "podTemplate", "metadata", "labels", PROFILE) || "",
    image: c?.image || "", memory: dig(c, "resources", "limits", "memory") || "", cpu: String(dig(c, "resources", "limits", "cpu") ?? ""),
    ports: ((c?.ports || []) as { containerPort: number }[]).map((p) => p.containerPort),
    warmTarget: Number(dig(t.warmPool, "spec", "replicas") ?? 0),
  };
}

export function Templates({ sel }: { sel?: { ns: string; name: string } }) {
  const { session, team } = useApp();
  const tpls = useAsync(() => api.templates(team), [team], { poll: 15000 });
  const [pick, setPick] = useState<string | undefined>(sel ? sel.ns + "/" + sel.name : undefined);
  const items = tpls.data || [];
  const cur = items.find((t) => { const i = tplInfo(t); return i.namespace + "/" + i.name === pick; }) || items[0];
  const all = !team;
  const anyWrite = session.namespaces.some((n) => perm(session, n, "writeTemplate").allowed);

  return (
    <>
      <Head title="Templates" sub="A template defines a kind of Sandbox: its image, size, ports and labels. The labels decide which policies apply, so only platform admins and team leads can change templates.">
        <a className="btn primary" href="#template/new" title={anyWrite ? undefined : "You can't write templates in any Team; you can still build one and copy its YAML."}>New template</a>
      </Head>
      {tpls.error && !tpls.data ? <ErrorNote error={tpls.error} retry={tpls.reload} /> : !tpls.data ? <Loading /> : !items.length ? (
        <section className="card"><div className="empty">No templates in {team || "any team"} yet. <a href="#template/new">Create one</a>.</div></section>
      ) : <>
        <section className="card"><div className="card-body flush wrap"><table className="tbl">
          <thead><tr><th>Template</th>{all && <th>Team</th>}<th>Label</th><th>Size</th><th className="c-num">Running</th><th>Warm pool</th></tr></thead>
          <tbody>{items.map((t) => {
            const i = tplInfo(t), k = i.namespace + "/" + i.name, on = t === cur;
            const choose = () => setPick(k);
            return (
              <tr key={k} className={"click" + (on ? " sel" : "")} tabIndex={0} aria-current={on ? "true" : undefined} onClick={choose}
                onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); choose(); } }}>
                <td><b>{i.name}</b>{i.description && <span className="sub">{i.description}</span>}</td>{all && <td>{i.namespace}</td>}
                <td className="mono">{i.profile ? `${PROFILE}=${i.profile}` : <span className="muted">none</span>}</td>
                <td className="num" style={{ whiteSpace: "nowrap" }}>{i.memory}{i.cpu ? `, ${i.cpu} vCPU` : ""}</td>
                <td className="c-num num">{fmtN(t.running)}</td>
                <td className="num" style={{ whiteSpace: "nowrap" }}>{t.warmPool ? `${t.ready} of ${i.warmTarget} ready` : <span className="muted">None</span>}</td>
              </tr>
            );
          })}</tbody></table></div></section>
        {cur && <Detail t={cur} />}
      </>}
    </>
  );
}

function Detail({ t }: { t: TemplateItem }) {
  const { session } = useApp();
  const i = tplInfo(t);
  const can = perm(session, i.namespace, "writeTemplate");
  const [yaml, setYaml] = useState(false);
  const eg = t.egressPolicies || [], ing = t.ingressPolicies || [];
  return (
    <section className="card">
      <div className="card-head"><div><h2>{i.name}</h2><p>{i.description || (t.spec ? "" : "Not written by the console.")}</p></div>
        <div className="row">
          <a className="btn small" href={href.editTemplate(i.namespace, i.name)}>{t.spec && can.allowed ? "Edit" : "Open in editor"}</a>
          <a className="btn small" href="#sandboxes" onClick={() => { prefill.listTemplate = i.name; }}>See its Sandboxes</a>
          <a className="btn small primary" href="#new" onClick={() => { prefill.newTemplate = i.namespace + "/" + i.name; }}>New Sandbox</a>
        </div></div>
      <div className="srow"><div><h3>Image</h3></div><div className="val">{i.image || "?"}</div></div>
      <div className="srow"><div><h3>Size</h3><p>Every Sandbox has a memory limit; the VM is sized from it.</p></div><div className="val">{i.memory || "?"} memory{i.cpu ? `, ${i.cpu} vCPU` : ""}</div></div>
      <div className="srow"><div><h3>Ports</h3><p>Only these can be reached through the ingress gateway, and only if an Ingress Policy allows it.</p></div><div className="val">{i.ports.join(", ") || "None"}</div></div>
      <div className="srow"><div><h3>Egress Policies</h3><p>Selected by its label. They decide what its Sandboxes can reach.</p></div>
        <PolicyLinks items={eg} tags to={(n) => href.policy(i.namespace, n)} none="None. Its Sandboxes can't reach anything." /></div>
      <div className="srow"><div><h3>Ingress Policies</h3><p>They decide who can reach its Sandboxes.</p></div>
        <PolicyLinks items={ing} to={(n) => href.ingress(i.namespace, n)} none="None. Nobody can reach its Sandboxes." /></div>
      <div className="srow"><div><h3>Inside the VM</h3><p>Root{t.spec?.docker ? ", Docker" : ""} and the boxe trust bundle at /etc/boxe/trust/ca-bundle.pem. No Kubernetes token, no real credentials.</p></div>
        <div className="val">{String(((t.template.spec as Record<string, unknown> | undefined)?.podTemplate as { spec?: { runtimeClassName?: string } } | undefined)?.spec?.runtimeClassName || "")}</div></div>
      <div className="card-body" style={{ borderTop: "1px solid var(--hair)" }}>
        <details open={yaml} onToggle={(e) => setYaml((e.currentTarget as HTMLDetailsElement).open)}><summary>YAML</summary>
          {yaml && <pre className="code" style={{ maxHeight: "60vh", overflow: "auto" }}>{toYAML(t.template)}{t.warmPool ? "\n---\n" + toYAML(t.warmPool) : ""}</pre>}</details>
      </div>
    </section>
  );
}
