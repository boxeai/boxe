import { useEffect, useState } from "react";

// Routes live in location.hash, as in the design:
//   #overview  #sandboxes  #sandbox/<ns>/<name>  #new
//   #templates  #templates/<ns>/<name>  #template/new  #template/<ns>/<name>
//   #policies  #policies/<ns>/<name>  #policy/new  #policy/<ns>/<name>
//   #ingress  #ingress/new  #ingress/<ns>/<name>
//   #credentials  #test
export type Route =
  | { page: "overview" }
  | { page: "sandboxes" }
  | { page: "sandbox"; ns: string; name: string }
  | { page: "new" }
  | { page: "templates"; sel?: { ns: string; name: string } }
  | { page: "template-edit"; ns?: string; name?: string }
  | { page: "policies"; sel?: { ns: string; name: string } }
  | { page: "policy-edit"; ns?: string; name?: string }
  | { page: "ingress"; sel?: { ns: string; name: string } }
  | { page: "ingress-edit"; ns?: string; name?: string }
  | { page: "credentials" }
  | { page: "test" };

export function parseHash(hash: string): Route {
  const parts = hash.replace(/^#/, "").split("/").filter(Boolean).map((p) => {
    try { return decodeURIComponent(p); } catch { return p; }
  });
  const [head, a, b] = parts;
  const pair = a && b ? { ns: a, name: b } : undefined;
  switch (head) {
    case "sandboxes": return { page: "sandboxes" };
    case "sandbox": return pair ? { page: "sandbox", ...pair } : { page: "sandboxes" };
    case "new": return { page: "new" };
    case "templates": return { page: "templates", sel: pair };
    case "template": return a === "new" ? { page: "template-edit" } : pair ? { page: "template-edit", ...pair } : { page: "templates" };
    case "policies": return { page: "policies", sel: pair };
    case "policy": return a === "new" ? { page: "policy-edit" } : pair ? { page: "policy-edit", ...pair } : { page: "policies" };
    case "ingress": return a === "new" ? { page: "ingress-edit" } : pair ? { page: "ingress-edit", ...pair } : { page: "ingress" };
    case "credentials": return { page: "credentials" };
    case "test": return { page: "test" };
    default: return { page: "overview" };
  }
}

export const href = {
  sandbox: (ns: string, name: string) => `#sandbox/${encodeURIComponent(ns)}/${encodeURIComponent(name)}`,
  policy: (ns: string, name: string) => `#policies/${encodeURIComponent(ns)}/${encodeURIComponent(name)}`,
  editPolicy: (ns: string, name: string) => `#policy/${encodeURIComponent(ns)}/${encodeURIComponent(name)}`,
  ingress: (ns: string, name: string) => `#ingress/${encodeURIComponent(ns)}/${encodeURIComponent(name)}`,
  template: (ns: string, name: string) => `#templates/${encodeURIComponent(ns)}/${encodeURIComponent(name)}`,
  editTemplate: (ns: string, name: string) => `#template/${encodeURIComponent(ns)}/${encodeURIComponent(name)}`,
};

export function useRoute(): [Route, string] {
  const [hash, setHash] = useState(location.hash);
  useEffect(() => {
    const on = () => { setHash(location.hash); window.scrollTo(0, 0); };
    addEventListener("hashchange", on);
    return () => removeEventListener("hashchange", on);
  }, []);
  return [parseHash(hash), hash];
}

export const go = (h: string) => { location.hash = h; };
