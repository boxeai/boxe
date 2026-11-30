export const fmtN = (n: number) => n.toLocaleString("en-US");

export const plural = (n: number, w: string, ws?: string) => fmtN(n) + " " + (n === 1 ? w : ws || w + "s");

/** HH:MM:SS in UTC, as the decision events are written. */
export const fmtTime = (t: string | number) => {
  const d = new Date(t);
  return isNaN(d.getTime()) ? "" : d.toISOString().slice(11, 19);
};

export const fmtMinute = (t: string | number) => {
  const d = new Date(t);
  return isNaN(d.getTime()) ? "" : d.toISOString().slice(11, 16);
};

/** "38 min", "2 h", "3 d": the age of something created at t. */
export function fmtAge(t: string, now = Date.now()): string {
  const ms = now - new Date(t).getTime();
  if (!isFinite(ms)) return "";
  const m = ms / 60000;
  if (m < 1) return "seconds";
  if (m < 60) return Math.round(m) + " min";
  if (m < 1440) return Math.floor(m / 60) + " h";
  return Math.floor(m / 1440) + " d";
}

export const minutesSince = (t: string | number, now = Date.now()) =>
  Math.max(1, Math.round((now - new Date(t).getTime()) / 60000));

export const shortCreator = (c?: string) => (c || "").replace("system:serviceaccount:", "");

export const key = (r: { namespace: string; name: string }) => r.namespace + "/" + r.name;

export const DNS_LABEL = /^[a-z0-9]([-a-z0-9]*[a-z0-9])?$/;

/** A small YAML writer for showing Kubernetes objects. Display only. */
export function toYAML(v: unknown, indent = 0): string {
  const pad = "  ".repeat(indent);
  const scalar = (x: unknown): string => {
    if (x === null || x === undefined) return "null";
    if (typeof x === "number" || typeof x === "boolean") return String(x);
    const s = String(x);
    if (s === "" || /^[\s]|[\s]$|[:#\[\]{},&*!|>'"%@`]|^(true|false|null|yes|no|~|-?\d+(\.\d+)?)$/i.test(s) || s.startsWith("-")) return JSON.stringify(s);
    return s;
  };
  if (Array.isArray(v)) {
    if (!v.length) return "[]";
    return v.map((x) => {
      if (x && typeof x === "object" && !Array.isArray(x) && Object.keys(x).length) {
        const inner = toYAML(x, indent + 1).replace(/^\s+/, "");
        return pad + "- " + inner;
      }
      return pad + "- " + (x && typeof x === "object" ? toYAML(x, indent + 1).trim() : scalar(x));
    }).join("\n");
  }
  if (v && typeof v === "object") {
    const entries = Object.entries(v as Record<string, unknown>).filter(([, x]) => x !== undefined);
    if (!entries.length) return "{}";
    return entries.map(([k, x]) => {
      const kk = scalar(k);
      if (x && typeof x === "object" && (Array.isArray(x) ? x.length : Object.keys(x).length)) return pad + kk + ":\n" + toYAML(x, indent + 1);
      if (x && typeof x === "object") return pad + kk + ": " + (Array.isArray(x) ? "[]" : "{}");
      return pad + kk + ": " + scalar(x);
    }).join("\n");
  }
  return pad + scalar(v);
}
