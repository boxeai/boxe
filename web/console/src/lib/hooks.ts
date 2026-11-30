import { useCallback, useEffect, useRef, useState } from "react";
import { errorText } from "../api/client";

export type Async<T> = { data: T | undefined; error: string | undefined; loading: boolean; reload: () => void };

/** Runs load whenever deps change; keeps the last data while reloading. */
export function useAsync<T>(load: () => Promise<T>, deps: unknown[], opts?: { poll?: number }): Async<T> {
  const [data, setData] = useState<T>();
  const [error, setError] = useState<string>();
  const [loading, setLoading] = useState(true);
  const [tick, setTick] = useState(0);
  const seq = useRef(0);
  const loadRef = useRef(load);
  loadRef.current = load;

  useEffect(() => {
    const my = ++seq.current;
    setLoading(true);
    loadRef.current().then(
      (d) => { if (my === seq.current) { setData(d); setError(undefined); setLoading(false); } },
      (e) => { if (my === seq.current) { setError(errorText(e)); setLoading(false); } },
    );
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, tick]);

  useEffect(() => {
    if (!opts?.poll) return;
    const id = setInterval(() => { if (!document.hidden) setTick((t) => t + 1); }, opts.poll);
    return () => clearInterval(id);
  }, [opts?.poll]);

  const reload = useCallback(() => setTick((t) => t + 1), []);
  return { data, error, loading, reload };
}

export function useDebounced<T>(value: T, ms: number): T {
  const [v, setV] = useState(value);
  useEffect(() => {
    const id = setTimeout(() => setV(value), ms);
    return () => clearTimeout(id);
  }, [value, ms]);
  return v;
}

export function copyText(text: string, toast: (m: string) => void) {
  try {
    navigator.clipboard.writeText(text).then(() => toast("Copied"), () => toast("Select the text to copy it"));
  } catch {
    toast("Select the text to copy it");
  }
}
