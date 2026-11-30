import { api } from "../api/client";
import { Chart } from "../components/Chart";
import { ErrorNote, Head, Loading } from "../components/bits";
import { prefill, useApp } from "../lib/app";
import { fmtN, minutesSince, plural } from "../lib/format";
import { useAsync } from "../lib/hooks";
import { href } from "../lib/route";

export function Overview() {
  const { team } = useApp();
  const ov = useAsync(() => api.overview(team), [team], { poll: 10000 });
  const o = ov.data;
  const all = !team;
  if (!o) return <><Head title="Overview" />{ov.error ? <ErrorNote error={ov.error} retry={ov.reload} /> : <Loading />}</>;
  const since = minutesSince(o.since);
  const span = since >= 60 ? "last hour" : `last ${plural(since, "minute")}`;
  const total = o.requests;
  return (
    <>
      <Head title="Overview" sub={<>{all ? "All teams" : "The " + team + " team"}, {span}.</>} />
      {ov.error && <div style={{ marginBottom: 16 }}><ErrorNote error={ov.error} retry={ov.reload} /></div>}
      <div className="tiles">
        <a className="card tile" href="#sandboxes" onClick={() => { prefill.listPreset = "Running"; }}><span>Running Sandboxes</span><b>{fmtN(o.running)}</b><small>{fmtN(o.other)} starting or with a problem</small></a>
        <div className="card tile"><span>Requests</span><b>{fmtN(total)}</b><small>{fmtN(o.wouldBlock)} would be blocked under Enforce</small></div>
        <a className={"card tile" + (o.blocked ? " alert" : "")} href="#sandboxes" onClick={() => { prefill.listPreset = "blocked"; }}><span>Blocked</span><b>{fmtN(o.blocked)}</b><small>{total ? (100 * o.blocked / total).toFixed(1) : 0}% of requests</small></a>
        <a className={"card tile" + (o.policiesRejected ? " alert" : "")} href="#policies"><span>Policies switched off</span><b>{fmtN(o.policiesRejected)}</b><small>{o.policiesRejected ? "by a conflict" : "none in conflict"}</small></a>
      </div>
      <div className="grid2">
        <div className="stack">
          <section className="card">
            <div className="card-head"><div><h2>Requests over time</h2><p>Every request from every Sandbox, per minute.</p></div>
              <div className="legend"><span><i style={{ background: "var(--c-allow)" }} />Allowed</span><span><i style={{ background: "var(--c-block)" }} />Blocked</span></div></div>
            <div className="card-body">{o.series.length ? <Chart buckets={o.series} /> : <p className="muted">No requests yet.</p>}</div>
          </section>
          <section className="card">
            <div className="card-head"><div><h2>Most blocked Sandboxes</h2><p>{cap(span)}. Select one to see what it was refused.</p></div>
              <a className="btn small" href="#sandboxes" onClick={() => { prefill.listPreset = "blocked"; }}>See all</a></div>
            <div className="card-body flush wrap">
              {o.mostBlocked.length ? (
                <table className="tbl"><thead><tr><th>Sandbox</th>{all && <th>Team</th>}<th>Class</th><th className="c-num">Blocked</th></tr></thead>
                  <tbody>{o.mostBlocked.map((s) => (
                    <tr key={s.namespace + "/" + s.name} className="click top" tabIndex={0}
                      onClick={() => { location.hash = href.sandbox(s.namespace, s.name); }}
                      onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); location.hash = href.sandbox(s.namespace, s.name); } }}>
                      <td><b>{s.name}</b></td>{all && <td>{s.namespace}</td>}<td className="muted">{s.class || (s.template ? "template " + s.template : "")}</td>
                      <td className="c-num num"><b className="red">{fmtN(s.blocked)}</b><span className="muted"> of {fmtN(s.requests)}</span></td>
                    </tr>
                  ))}</tbody></table>
              ) : <div className="empty">Nothing blocked.</div>}
            </div>
          </section>
        </div>
        <section className="card">
          <div className="card-head"><div><h2>Needs attention</h2><p>{o.attention.length ? "Things that stop Sandboxes reaching what their policies intend." : ""}</p></div></div>
          <div className="card-body">
            {o.attention.length ? (
              <div className="attention" style={{ margin: 0 }}>
                {o.attention.map((i, n) => (
                  <div className="att" key={n}><span className="ico" aria-hidden="true">!</span><div><b>{i.title}</b><span>{i.detail}</span></div>
                    {i.link ? <a className="btn small" href={i.link}>Review</a> : <span />}</div>
                ))}
              </div>
            ) : <p className="muted">Nothing needs attention.</p>}
          </div>
        </section>
      </div>
    </>
  );
}

const cap = (s: string) => s.replace(/^\w/, (c) => c.toUpperCase());
