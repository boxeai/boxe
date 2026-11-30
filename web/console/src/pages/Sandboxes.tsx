import { useEffect, useRef, useState } from "react";
import { api, errorText } from "../api/client";
import type { SandboxRow } from "../api/types";
import { ErrorNote, Pill } from "../components/bits";
import { perm, prefill, useApp } from "../lib/app";
import { fmtAge, fmtN, key, plural, shortCreator } from "../lib/format";
import { useAsync, useDebounced } from "../lib/hooks";
import { href } from "../lib/route";

type Status = "all" | "Running" | "Starting" | "Problem";
type ListState = { q: string; status: Status; owner: "me" | "all"; tpl: string; blocked: boolean; sort: string; page: number; size: number };

// Kept between visits, as the design does: coming back finds the same list.
const saved: ListState = { q: "", status: "all", owner: "me", tpl: "", blocked: false, sort: "newest", page: 0, size: 50 };

const STATUS_LABEL: Record<Status, string> = { all: "All", Running: "Running", Starting: "Starting", Problem: "Problem" };

function Hl({ text, q }: { text: string; q: string }) {
  const i = q ? text.toLowerCase().indexOf(q.toLowerCase()) : -1;
  if (i < 0) return <>{text}</>;
  return <>{text.slice(0, i)}<mark>{text.slice(i, i + q.length)}</mark>{text.slice(i + q.length)}</>;
}

export function Sandboxes() {
  const { session, team, toast } = useApp();
  const [L, setL] = useState<ListState>(() => {
    if (prefill.listPreset === "Running") Object.assign(saved, { q: "", tpl: "", owner: "all", status: "Running", blocked: false, page: 0 });
    if (prefill.listPreset === "blocked") Object.assign(saved, { q: "", tpl: "", owner: "all", status: "all", blocked: true, sort: "blocked", page: 0 });
    if (prefill.listTemplate) Object.assign(saved, { q: "", tpl: prefill.listTemplate, owner: "all", status: "all", blocked: false, page: 0 });
    prefill.listPreset = undefined; prefill.listTemplate = undefined;
    return { ...saved };
  });
  const set = (p: Partial<ListState>) => setL((s) => { const n = { ...s, ...p }; Object.assign(saved, n); return n; });
  const [sel, setSel] = useState<Set<string>>(new Set());
  const [confirm, setConfirm] = useState(false);
  const [busy, setBusy] = useState(false);
  const [bulkErr, setBulkErr] = useState<string>();
  const q = useDebounced(L.q.trim(), 200);
  const search = useRef<HTMLInputElement>(null);

  const list = useAsync(() => api.sandboxes({
    namespace: team, q, state: L.status === "all" ? "" : L.status, template: L.tpl, owner: L.owner,
    blocked: L.blocked, sort: L.sort, page: L.page, size: L.size,
  }), [team, q, L.status, L.tpl, L.owner, L.blocked, L.sort, L.page, L.size], { poll: 15000 });
  const tpls = useAsync(() => api.templates(team), [team]);
  const pools = useAsync(() => api.warmPools(team), [team], { poll: 15000 });

  useEffect(() => { setSel(new Set()); setConfirm(false); }, [team]);
  useEffect(() => {
    const on = (e: KeyboardEvent) => {
      const t = e.target as HTMLElement;
      if (e.key === "/" && !/^(INPUT|SELECT|TEXTAREA)$/.test(t.tagName) && !t.isContentEditable && search.current) { e.preventDefault(); search.current.focus(); }
    };
    document.addEventListener("keydown", on);
    return () => document.removeEventListener("keydown", on);
  }, []);

  const d = list.data;
  const rows = d?.items || [];
  const total = d?.total || 0;
  const pages = Math.max(1, Math.ceil(total / L.size));
  useEffect(() => { if (d && L.page >= pages) set({ page: pages - 1 }); }, [d, pages]); // eslint-disable-line react-hooks/exhaustive-deps
  const showTeam = !team;
  const canDel = (s: SandboxRow) => perm(session, s.namespace, "deleteSandbox");
  const pickable = rows.filter((s) => canDel(s).allowed);
  const allPicked = pickable.length > 0 && pickable.every((s) => sel.has(key(s)));
  const tplNames = [...new Set((tpls.data || []).map((t) => t.spec?.name || t.template.metadata?.name || "").filter(Boolean))].sort();

  const chips: [string, string][] = [];
  if (L.q) chips.push(["q", `Name or creator contains "${L.q}"`]);
  if (L.tpl) chips.push(["tpl", "Template is " + L.tpl]);
  if (L.blocked) chips.push(["blocked", "Has blocked requests"]);
  if (L.status !== "all") chips.push(["status", "Status is " + STATUS_LABEL[L.status]]);
  const unfilter = (k: string) => {
    if (k === "all") set({ q: "", tpl: "", blocked: false, status: "all", page: 0 });
    else set({ [k === "q" ? "q" : k === "tpl" ? "tpl" : k === "blocked" ? "blocked" : "status"]: k === "blocked" ? false : k === "status" ? "all" : "", page: 0 } as Partial<ListState>);
  };
  const from = total ? L.page * L.size + 1 : 0, to = Math.min(total, L.page * L.size + rows.length);

  const toggle = (k: string, on: boolean) => { setSel((s) => { const n = new Set(s); if (on) n.add(k); else n.delete(k); return n; }); setConfirm(false); };

  async function bulkDelete() {
    setBusy(true); setBulkErr(undefined);
    const keys = [...sel];
    const errs: string[] = [];
    let ok = 0;
    for (const k of keys) {
      const [ns, ...rest] = k.split("/");
      try { await api.deleteSandbox(ns || "", rest.join("/")); ok++; } catch (e) { errs.push(`${k}: ${errorText(e)}`); }
    }
    setBusy(false); setConfirm(false); setSel(new Set());
    if (ok) toast(plural(ok, "Sandbox", "Sandboxes") + " deleted");
    if (errs.length) setBulkErr(errs.join("\n"));
    list.reload();
  }

  const open = (s: SandboxRow) => { location.hash = href.sandbox(s.namespace, s.name); };
  const poolRows = pools.data || [];

  return (
    <>
      <div className="head"><div><h1>Sandboxes</h1><p>{d ? fmtN(d.everyone) : "…"} in {team ? team : "all teams"}. Search, filter and sort to find the ones you need.</p></div>
        <div className="seg" role="group" aria-label="Whose Sandboxes">
          <button type="button" aria-pressed={L.owner === "me"} onClick={() => set({ owner: "me", page: 0 })}>Created by me <span className="num muted">{d ? fmtN(d.mine) : ""}</span></button>
          <button type="button" aria-pressed={L.owner === "all"} onClick={() => set({ owner: "all", page: 0 })}>Everyone's <span className="num muted">{d ? fmtN(d.everyone) : ""}</span></button>
        </div>
      </div>
      {bulkErr && <div style={{ marginBottom: 16 }}><ErrorNote error={bulkErr} /></div>}
      <section className="card">
        <div className="ltabs" role="tablist" aria-label="Status">
          {(["all", "Running", "Starting", "Problem"] as Status[]).map((k) => (
            <button type="button" role="tab" key={k} aria-selected={L.status === k} onClick={() => set({ status: k, page: 0 })}>
              {STATUS_LABEL[k]}<span className="num">{d ? fmtN(k === "all" ? d.counts.all : d.counts[k]) : ""}</span>
            </button>
          ))}
        </div>
        {sel.size ? (
          <div className="ltools bulk">
            {confirm ? <>
              <span><b>Delete {plural(sel.size, "Sandbox", "Sandboxes")}?</b> Their VMs and workspaces are deleted, and they lose all access. This can't be undone.</span>
              <div className="row"><button type="button" className="btn danger primary" disabled={busy} onClick={bulkDelete}>{busy ? "Deleting…" : "Delete " + plural(sel.size, "Sandbox", "Sandboxes")}</button><button type="button" className="btn" onClick={() => setConfirm(false)}>Cancel</button></div>
            </> : <>
              <b>{fmtN(sel.size)} selected</b>
              <div className="row"><button type="button" className="btn danger" onClick={() => setConfirm(true)}>Delete</button><button type="button" className="btn" onClick={() => { setSel(new Set()); setConfirm(false); }}>Clear selection</button></div>
            </>}
          </div>
        ) : (
          <div className="ltools">
            <div className="search">
              <svg viewBox="0 0 16 16" aria-hidden="true"><circle cx="7" cy="7" r="4.5" fill="none" stroke="currentColor" strokeWidth="1.5" /><path d="m10.5 10.5 3.5 3.5" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" /></svg>
              <label className="sr" htmlFor="q">Search by name or creator</label>
              <input id="q" ref={search} className="input" type="search" placeholder="Search by name or creator" value={L.q} autoComplete="off" spellCheck={false}
                onChange={(e) => set({ q: e.target.value, page: 0 })} />
              <kbd aria-hidden="true">/</kbd>
            </div>
            <label className="sr" htmlFor="fTpl">Template</label>
            <select className="select narrow" id="fTpl" value={L.tpl} onChange={(e) => set({ tpl: e.target.value, page: 0 })}>
              <option value="">Any template</option>
              {(L.tpl && !tplNames.includes(L.tpl) ? [L.tpl, ...tplNames] : tplNames).map((t) => <option key={t} value={t}>{t}</option>)}
            </select>
            <label className="check"><input type="checkbox" checked={L.blocked} onChange={(e) => set({ blocked: e.target.checked, page: 0 })} /> Has blocked requests</label>
            <label className="sr" htmlFor="fSort">Sort</label>
            <select className="select narrow" id="fSort" style={{ marginLeft: "auto" }} value={L.sort} onChange={(e) => set({ sort: e.target.value, page: 0 })}>
              <option value="newest">Newest first</option><option value="oldest">Oldest first</option><option value="name">Name, A to Z</option><option value="blocked">Most blocked</option>
            </select>
          </div>
        )}
        {chips.length > 0 && (
          <div className="fchips">
            {chips.map(([k, l]) => <span className="fchip" key={k}>{l}<button type="button" aria-label={"Remove filter: " + l} onClick={() => unfilter(k)}>×</button></span>)}
            <button type="button" className="link" onClick={() => unfilter("all")}>Clear all</button>
          </div>
        )}
        <div className="wrap" aria-busy={list.loading}>
          {list.error && !d ? <div className="card-body"><ErrorNote error={list.error} retry={list.reload} /></div>
            : !d ? <div className="empty" role="status">Loading…</div>
            : rows.length ? (
              <table className="tbl fleet">
                <thead><tr>
                  <th className="c-sel"><input type="checkbox" aria-label="Select every Sandbox on this page you can delete" checked={allPicked} disabled={!pickable.length}
                    onChange={(e) => { const on = e.target.checked; setSel((s) => { const n = new Set(s); pickable.forEach((r) => (on ? n.add(key(r)) : n.delete(key(r)))); return n; }); setConfirm(false); }} /></th>
                  <th>Name</th>{showTeam && <th className="c-team">Team</th>}<th>Status</th><th className="c-num">Blocked</th>{L.owner === "all" && <th className="c-owner">Created by</th>}<th className="c-age">Age</th>
                </tr></thead>
                <tbody>{rows.map((s) => {
                  const p = canDel(s), k = key(s);
                  return (
                    <tr key={k} className="click" tabIndex={0} onClick={() => open(s)}
                      onKeyDown={(e) => { if (e.target === e.currentTarget && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); open(s); } }}>
                      <td className="c-sel" onClick={(e) => e.stopPropagation()}>
                        <input type="checkbox" data-pick={k} aria-label={"Select " + s.name} checked={sel.has(k)} disabled={!p.allowed} title={p.allowed ? undefined : p.text}
                          onChange={(e) => toggle(k, e.target.checked)} />
                      </td>
                      <td><b className="name"><Hl text={s.name} q={L.q.trim()} /></b><span className="sub">{s.template}</span></td>
                      {showTeam && <td className="c-team">{s.namespace}</td>}
                      <td><Pill state={s.state} title={s.detail} />{s.detail && s.state !== "Running" && <span className="sub">{s.detail}</span>}</td>
                      <td className="c-num num">{s.state !== "Running" && !s.requests ? <span className="zero">–</span>
                        : s.blocked ? <><b className="red">{fmtN(s.blocked)}</b><span className="muted"> of {fmtN(s.requests)}</span></>
                        : <><span className="zero">0</span><span className="muted"> of {fmtN(s.requests)}</span></>}</td>
                      {L.owner === "all" && <td className="c-owner">{s.creator ? <Hl text={shortCreator(s.creator)} q={L.q.trim()} /> : ""}</td>}
                      <td className="c-age num">{fmtAge(s.createdAt)}</td>
                    </tr>
                  );
                })}</tbody>
              </table>
            ) : (
              <div className="empty"><b style={{ display: "block", color: "var(--ink)", fontSize: "var(--s-3)", marginBottom: 4 }}>No Sandboxes match</b>
                {chips.length || L.owner === "me"
                  ? <><span>Try fewer filters{L.owner === "me" ? ", or switch to Everyone's" : ""}.</span> <button type="button" className="link" onClick={() => unfilter("all")}>Clear all filters</button></>
                  : <a href="#new">Create a Sandbox</a>}
              </div>
            )}
        </div>
        <div className="pager">
          <span className="num">{total ? `${fmtN(from)}–${fmtN(to)} of ${fmtN(total)}` : "0 results"}</span>
          <label className="row" style={{ gap: 6, fontSize: "var(--s-1)" }}>Rows per page
            <select className="select narrow" value={L.size} onChange={(e) => set({ size: Number(e.target.value), page: 0 })}>{[25, 50, 100].map((n) => <option key={n} value={n}>{n}</option>)}</select></label>
          <div className="row" style={{ marginLeft: "auto" }}>
            <button type="button" className="btn small" disabled={!L.page} onClick={() => set({ page: L.page - 1 })} aria-label="Previous page">Previous</button>
            <span className="num muted" style={{ fontSize: "var(--s-1)" }}>Page {L.page + 1} of {fmtN(pages)}</span>
            <button type="button" className="btn small" disabled={L.page >= pages - 1} onClick={() => set({ page: L.page + 1 })} aria-label="Next page">Next</button>
          </div>
        </div>
      </section>
      <section className="card">
        <div className="card-head"><div><h2>Warm pools</h2><p>VMs started ahead of time, so a new Sandbox from these templates is ready at once. They have no identity or access until claimed.</p></div></div>
        <div className="card-body flush wrap">
          {pools.error ? <div className="card-body"><ErrorNote error={pools.error} retry={pools.reload} /></div>
            : !poolRows.length ? <div className="empty">{pools.data ? "No warm pools." : "Loading…"}</div>
            : <table className="tbl"><thead><tr><th>Template</th>{showTeam && <th>Team</th>}<th>Ready</th><th /></tr></thead>
              <tbody>{poolRows.map((p) => (
                <tr key={p.namespace + "/" + p.name}><td><b>{p.template}</b></td>{showTeam && <td>{p.namespace}</td>}
                  <td className="num">{p.ready} of {p.replicas}{p.ready < p.replicas / 2 && <span className="muted"> (refilling)</span>}</td>
                  <td style={{ textAlign: "right" }}><a className="btn small" href="#new" onClick={() => { prefill.newTemplate = p.namespace + "/" + p.template; }}>New from {p.template}</a></td></tr>
              ))}</tbody></table>}
        </div>
      </section>
    </>
  );
}
