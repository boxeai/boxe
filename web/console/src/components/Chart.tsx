import { useRef, useState } from "react";
import type { Overview } from "../api/types";
import { fmtMinute, fmtN } from "../lib/format";

type Bucket = Overview["series"][number];

/** Allowed and blocked requests per minute, stacked; one tooltip with every series. */
export function Chart({ buckets }: { buckets: Bucket[] }) {
  const W = 720, H = 200, padL = 44, padB = 24, padT = 8, n = Math.max(1, buckets.length);
  const max = Math.max(4, ...buckets.map((b) => b.allowed + b.blocked));
  const mag = Math.pow(10, Math.floor(Math.log10(max / 3)));
  const tickStep = [1, 2, 5, 10].map((m) => m * mag).find((v) => max / v <= 4) || 10 * mag;
  const top = Math.ceil(max / tickStep) * tickStep;
  const y = (v: number) => padT + (H - padT - padB) * (1 - v / top);
  const bw = (W - padL) / n, barW = Math.max(3, bw - 3);
  const [on, setOn] = useState<number | null>(null);
  const box = useRef<HTMLDivElement>(null);
  const tipRef = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState<{ x: number; y: number }>({ x: 0, y: 0 });

  const show = (i: number, el: Element) => {
    setOn(i);
    const cb = box.current?.getBoundingClientRect(), rb = el.getBoundingClientRect();
    if (!cb) return;
    const tw = tipRef.current?.offsetWidth || 170, th = tipRef.current?.offsetHeight || 80;
    setPos({ x: Math.min(cb.width - tw, Math.max(0, rb.left - cb.left + rb.width / 2 - tw / 2)), y: Math.max(0, rb.top - cb.top - 8 - th + 40) });
  };
  const ticks: number[] = [];
  for (let v = 0; v <= top; v += tickStep) ticks.push(v);
  const b = on != null ? buckets[on] : undefined;

  return (
    <>
      <div className="chart" ref={box} onPointerLeave={() => setOn(null)}>
        <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Allowed and blocked requests per minute">
          {ticks.map((v) => (
            <g key={v}><line x1={padL} x2={W} y1={y(v)} y2={y(v)} stroke="var(--hair)" strokeWidth="1" /><text x={padL - 8} y={y(v) + 4} textAnchor="end">{fmtN(v)}</text></g>
          ))}
          {buckets.map((bk, i) => {
            const x = padL + i * bw + (bw - barW) / 2, ya = y(bk.allowed), yb = y(bk.allowed + bk.blocked), gap = bk.allowed && bk.blocked ? 2 : 0;
            return (
              <g key={bk.t}>
                <rect className="hit" x={padL + i * bw} y={padT} width={bw} height={H - padT - padB} tabIndex={i === buckets.length - 1 ? 0 : -1}
                  aria-label={`${fmtMinute(bk.t)}: ${bk.allowed} allowed, ${bk.blocked} blocked`}
                  onPointerOver={(e) => show(i, e.currentTarget)} onFocus={(e) => show(i, e.currentTarget)} onBlur={() => setOn(null)}
                  onKeyDown={(e) => {
                    if (e.key !== "ArrowLeft" && e.key !== "ArrowRight") return;
                    e.preventDefault();
                    const next = (e.currentTarget.parentNode?.parentNode as SVGElement | null)?.querySelectorAll<SVGRectElement>("rect.hit")[i + (e.key === "ArrowLeft" ? -1 : 1)];
                    next?.focus();
                  }} />
                <g className={on === i ? "on" : ""} pointerEvents="none">
                  {bk.allowed > 0 && <rect x={x} y={ya} width={barW} height={y(0) - ya} rx="1.5" fill="var(--c-allow)" />}
                  {bk.blocked > 0 && <rect x={x} y={yb} width={barW} height={Math.max(2, ya - yb - gap)} rx="1.5" fill="var(--c-block)" />}
                </g>
                {i % 15 === 0 && <text x={x + barW / 2} y={H - 6} textAnchor="middle">{fmtMinute(bk.t)}</text>}
              </g>
            );
          })}
        </svg>
        <div className="tip" ref={tipRef} hidden={!b} style={{ left: pos.x, top: pos.y }}>
          {b && <>
            <div className="t">{fmtMinute(b.t)} to {fmtMinute(new Date(b.t).getTime() + 60000)}</div>
            <div className="r"><i style={{ background: "var(--c-allow)" }} /><b>{fmtN(b.allowed)}</b><span>Allowed</span></div>
            <div className="r"><i style={{ background: "var(--c-block)" }} /><b>{fmtN(b.blocked)}</b><span>Blocked</span></div>
            {b.wouldBlock > 0 && <div className="t">{fmtN(b.wouldBlock)} of the allowed would be blocked under Enforce</div>}
          </>}
        </div>
      </div>
      <details style={{ marginTop: 10 }}><summary>Show as a table</summary>
        <div className="wrap"><table className="tbl"><thead><tr><th>Minute</th><th className="c-num">Allowed</th><th className="c-num">Would be blocked</th><th className="c-num">Blocked</th></tr></thead>
          <tbody>{buckets.slice().reverse().map((bk) => (
            <tr key={bk.t}><td className="num">{fmtMinute(bk.t)}</td><td className="c-num num">{fmtN(bk.allowed)}</td><td className="c-num num">{fmtN(bk.wouldBlock)}</td><td className="c-num num">{fmtN(bk.blocked)}</td></tr>
          ))}</tbody></table></div>
      </details>
    </>
  );
}
