import { Fragment, type ReactNode } from "react";
import type { PolicyStatus, SandboxState } from "../api/types";
import type { Kind, Step } from "../lib/decision";
import { copyText } from "../lib/hooks";
import { useApp } from "../lib/app";

/** A decision's icon: a check, a cross, or a warning for Audit. Always paired with a word. */
export function Mark({ kind, dns, big }: { kind: Kind; dns?: boolean; big?: boolean }) {
  return (
    <svg className={"mark " + kind + (dns ? " dns" : "") + (big ? " big" : "")} viewBox="0 0 16 16" aria-hidden="true">
      {kind === "audit"
        ? <><path d="M8 1.8 14.8 13.6H1.2Z" fill="currentColor" stroke="currentColor" strokeWidth="1.2" strokeLinejoin="round" /><path d="M8 6v3.6" stroke="var(--background)" strokeWidth="1.5" strokeLinecap="round" /><circle cx="8" cy="11.6" r=".85" fill="var(--background)" /></>
        : <><circle cx="8" cy="8" r="7" fill="currentColor" />
          {kind === "deny"
            ? <path d="m5.6 5.6 4.8 4.8m0-4.8-4.8 4.8" stroke="var(--background)" strokeWidth="1.6" strokeLinecap="round" />
            : <path d="m5 8.2 2 2 4-4.2" fill="none" stroke="var(--background)" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />}</>}
    </svg>
  );
}

const STATUS: Record<string, [string, string]> = {
  Running: ["running", "Running"], Starting: ["starting", "Starting"], Problem: ["problem", "Problem"],
};
export function Pill({ state, title }: { state: SandboxState | string; title?: string }) {
  const [c, l] = STATUS[state] || ["starting", state];
  return <span className={"pill " + c} title={title}>{l}</span>;
}

export function ModeTag({ status, mode }: { status?: PolicyStatus; mode?: string }) {
  if (status?.accepted === "False") return <span className="tag off" title={status.message}>Switched off</span>;
  if (status?.accepted === "Unknown") return <span className="tag" title="boxe hasn't checked this version yet">Checking</span>;
  if ((mode || status?.mode) === "Audit") return <span className="tag audit">Audit</span>;
  return <span className="tag enforce">Enforced</span>;
}

/** Policies as a list, each name beside its own state. */
export function PolicyLinks({ items, to, tags, none }: { items: PolicyStatus[]; to: (name: string) => string; tags?: boolean; none: ReactNode }) {
  if (!items.length) return <span className="muted">{none}</span>;
  return (
    <ul className="plist">
      {items.map((p) => <li key={p.name}><a href={to(p.name.split("/").pop() || p.name)}>{p.name}</a>{tags && <ModeTag status={p} />}</li>)}
    </ul>
  );
}

export function Seg<T extends string>({ value, options, onChange, label }: { value: T; options: [T, ReactNode][]; onChange: (v: T) => void; label: string }) {
  return (
    <div className="seg" role="group" aria-label={label}>
      {options.map(([v, l]) => <button type="button" key={v} aria-pressed={value === v} onClick={() => onChange(v)}>{l}</button>)}
    </div>
  );
}

export function Steps({ steps }: { steps: Step[] }) {
  return (
    <ol className="steps">
      {steps.map((s, i) => <li key={i} className={s.cls}><div><b>{s.title}</b><span>{s.text}</span></div></li>)}
    </ol>
  );
}

export function Cli({ text, id }: { text: string; id?: string }) {
  const { toast } = useApp();
  return (
    <div className="cli"><pre className="code" id={id}>{text}</pre><button type="button" className="btn" onClick={() => copyText(text, toast)}>Copy</button></div>
  );
}

export function Loading({ what }: { what?: string }) {
  return <div className="empty" role="status">Loading{what ? " " + what : ""}…</div>;
}

export function ErrorNote({ error, retry }: { error: string; retry?: () => void }) {
  return (
    <div className="note bad" role="alert"><b>Something went wrong</b><span>{error}</span>
      {retry && <span><button type="button" className="link" onClick={retry}>Try again</button></span>}</div>
  );
}

/** A permission refusal, as the design writes it beside a disabled control. */
export function Refusal({ text }: { text: string }) {
  return text ? <span className="muted" style={{ fontSize: "var(--s-1)", marginLeft: 10 }}>{text}</span> : null;
}

export function Head({ title, sub, children }: { title: ReactNode; sub?: ReactNode; children?: ReactNode }) {
  return (
    <div className="head"><div><h1>{title}</h1>{sub && <p>{sub}</p>}</div>{children}</div>
  );
}

/** Messages under a field: errors, then warnings, then hints. */
export function Msgs({ errors, warnings, infos }: { errors?: string[]; warnings?: string[]; infos?: string[] }) {
  return (
    <>
      {errors?.map((m, i) => <span className="err" key={"e" + i}>{m}</span>)}
      {warnings?.map((m, i) => <span className="warnmsg" key={"w" + i}>{m}</span>)}
      {infos?.map((m, i) => <span className="hint" key={"i" + i}>{m}</span>)}
    </>
  );
}

/** Wrap a host at its dots, never mid-word. */
export function Host({ h }: { h: string }) {
  const parts = h.split(".");
  return <>{parts.map((p, i) => <Fragment key={i}>{i ? <>.<wbr /></> : null}{p}</Fragment>)}</>;
}
