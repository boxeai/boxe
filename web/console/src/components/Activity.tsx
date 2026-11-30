import { useEffect, useMemo, useRef, useState } from "react";
import { api } from "../api/client";
import type { DecisionEvent } from "../api/types";
import { eventKind, isDNS, isIncoming, requestParts, resultWord, whyEvent } from "../lib/decision";
import { fmtN, fmtTime, minutesSince, plural } from "../lib/format";
import { ErrorNote, Mark, Seg } from "./bits";
import { EventDetail } from "./EventDetail";

type Row = { id: number; e: DecisionEvent };
const MAX = 500;
const sig = (e: DecisionEvent) => [e.time, e.stage, e.decision, e.reason, e.tunnel_id, e.request_id, e.dns?.qname, e.instance].join("|");

/**
 * The live feed of one Sandbox's decisions. New events wait behind a
 * "Show N new requests" button, so nothing moves while someone reads.
 */
export function Activity({ ns, name, labels, onBlocked }: { ns: string; name: string; labels: Record<string, string>; onBlocked?: (n: number) => void }) {
  const [rows, setRows] = useState<Row[]>([]);
  const [pending, setPending] = useState<Row[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [error, setError] = useState<string>();
  const [live, setLive] = useState<"connecting" | "live" | "retrying">("connecting");
  const [show, setShow] = useState<"all" | "blocked" | "audit">("all");
  const [dns, setDns] = useState(false);
  const [open, setOpen] = useState<number | null>(null);
  const seq = useRef(0);
  const seen = useRef(new Set<string>());
  const sandbox = ns + "/" + name;

  useEffect(() => {
    let closed = false;
    seen.current = new Set();
    const wrap = (e: DecisionEvent): Row | null => {
      const s = sig(e);
      if (seen.current.has(s)) return null;
      seen.current.add(s);
      return { id: ++seq.current, e };
    };
    api.recentEvents({ sandbox, limit: 200 }).then(
      (r) => { if (closed) return; setRows(r.items.map(wrap).filter((x): x is Row => !!x)); setLoaded(true); },
      (e) => { if (closed) return; setError(String(e?.message || e)); setLoaded(true); },
    );
    let es: EventSource | null = null;
    try {
      es = new EventSource(api.streamURL({ sandbox }));
      es.onopen = () => setLive("live");
      es.onerror = () => setLive("retrying");
      es.addEventListener("decision", (m) => {
        let e: DecisionEvent;
        try { e = JSON.parse((m as MessageEvent).data); } catch { return; }
        if (e.schema !== 1) return; // a consumer refuses a schema it does not know
        const w = wrap(e);
        if (w) setPending((p) => [w, ...p].slice(0, MAX));
      });
    } catch { setLive("retrying"); }
    return () => { closed = true; es?.close(); };
  }, [sandbox]);

  // With nothing on screen yet, new events show at once: there's nothing to keep still.
  useEffect(() => {
    if (loaded && !rows.length && pending.length) { setRows(pending); setPending([]); }
  }, [loaded, rows.length, pending]);

  const visible = (r: Row) => dns || !isDNS(r.e);
  const stats = useMemo(() => {
    const evs = rows.map((r) => r.e).filter((e) => !isDNS(e) && !isIncoming(e) && e.stage !== "connect");
    const blocked = evs.filter((e) => e.decision === "deny").length;
    const audit = evs.filter((e) => e.would_deny).length;
    const oldest = evs.length ? evs[evs.length - 1]!.time : undefined;
    return { total: evs.length, blocked, audit, oldest };
  }, [rows]);
  useEffect(() => { onBlocked?.(stats.blocked); }, [stats.blocked, onBlocked]);

  const fresh = pending.filter(visible).length;
  const shown = rows.filter(visible).filter((r) => show === "all" || (show === "blocked" && r.e.decision === "deny") || (show === "audit" && r.e.would_deny));
  const summary = stats.total
    ? <>In the last {plural(minutesSince(stats.oldest!), "minute")}, {fmtN(stats.total - stats.blocked)} {stats.total - stats.blocked === 1 ? "request was" : "requests were"} allowed and <b className={stats.blocked ? "red" : ""}>{fmtN(stats.blocked)}</b> {stats.blocked === 1 ? "was" : "were"} blocked.{stats.audit ? ` ${fmtN(stats.audit)} would be blocked once an Audit policy is enforced.` : ""}</>
    : "No requests yet.";

  return (
    <section className="card">
      <div className="card-head">
        <div><h2>Requests</h2><p>{summary} Select one to see why.{live === "retrying" && <span className="spinner"> Reconnecting to the live feed…</span>}</p></div>
        <div className="row">
          <Seg label="Show" value={show} onChange={setShow}
            options={[["all", "All"], ["blocked", "Blocked"], ...(stats.audit || show === "audit" ? [["audit", "Would be blocked"] as ["audit", string]] : [])]} />
          <label className="check"><input type="checkbox" checked={dns} onChange={(e) => setDns(e.target.checked)} /> DNS lookups</label>
        </div>
      </div>
      <div className="newpill" hidden={!fresh} style={{ margin: "10px 0 0" }}>
        <button type="button" className="btn small" onClick={() => { setRows((r) => [...pending, ...r].slice(0, MAX)); setPending([]); }}>Show {plural(fresh, "new request")}</button>
      </div>
      <div className="acts" style={{ borderTop: 0 }} aria-live="polite" aria-relevant="additions">
        {error && <div className="card-body"><ErrorNote error={error} /></div>}
        {!loaded ? <div className="empty" role="status">Loading activity…</div>
          : shown.length ? shown.map((r) => {
            const e = r.e, k = eventKind(e), d = isDNS(e), inc = isIncoming(e), p = requestParts(e), isOpen = open === r.id;
            return (
              <div key={r.id}>
                <button type="button" className={`act ${k}${d ? " dns" : ""}`} aria-expanded={isOpen} onClick={() => setOpen(isOpen ? null : r.id)}>
                  <Mark kind={k} dns={d} />
                  <span className="time">{fmtTime(e.time)}</span>
                  <span className="rq"><b className={inc ? "in" : ""}>{p.verb}</b><span className="h">{p.host}</span>{p.rest}</span>
                  <span className="res"><b className={inc && k !== "deny" ? "incoming" : ""}>{resultWord(e)}</b><span>{whyEvent(e)}</span></span>
                </button>
                {isOpen && <EventDetail e={e} ns={ns} name={name} labels={labels} />}
              </div>
            );
          }) : <div className="empty">{show === "blocked" ? "Nothing was blocked." : show === "audit" ? "Nothing would be blocked." : "No requests yet. They show up here as the Sandbox makes them."}</div>}
      </div>
    </section>
  );
}
