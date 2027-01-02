import { useEffect, useReducer, useRef, useState } from "react";
import { fresh, type Data, type Report } from "./types";

export type Result = Omit<Report, "memory">;
type State = { past: Data[]; current: Data; future: Data[] };
export function history(h: State, action: Data | "undo" | "redo"): State {
  if (action === "undo")
    return h.past.length
      ? {
          past: h.past.slice(0, -1),
          current: h.past.at(-1)!,
          future: [h.current, ...h.future],
        }
      : h;
  if (action === "redo")
    return h.future.length
      ? {
          past: [...h.past, h.current],
          current: h.future[0],
          future: h.future.slice(1),
        }
      : h;
  return {
    past: [...h.past.slice(-39), h.current],
    current: action,
    future: [],
  };
}
export function useInvestigation() {
  const [state, change] = useReducer(history, {
    past: [],
    current: fresh(),
    future: [],
  });
  const [result, setResult] = useState<{
    input: Data;
    report?: Result;
    error?: string;
  }>();
  const [instant, run] = useState(0);
  const revision = useRef(0),
    worker = useRef<Worker | null>(null);
  const data = state.current;
  useEffect(() => {
    const w = new Worker(new URL("./worker.ts", import.meta.url), {
      type: "module",
    });
    worker.current = w;
    return () => {
      w.terminate();
      worker.current = null;
    };
  }, []);
  const previous = useRef(instant);
  useEffect(() => {
    const w = worker.current!,
      n = ++revision.current;
    const forced = previous.current !== instant;
    previous.current = instant;
    w.onmessage = ({ data: r }) => {
      if (r.revision === n)
        setResult({ input: data, report: r.report, error: r.error });
    };
    w.onerror = (e) => {
      e.preventDefault();
      setResult({
        input: data,
        error: "Local processing failed. Start a new investigation to retry.",
      });
    };
    const id = setTimeout(
      () => w.postMessage({ revision: n, input: data }),
      forced || !data.text ? 0 : 220,
    );
    return () => clearTimeout(id);
  }, [data, instant]);
  const current = result?.input === data ? result : undefined;
  return {
    data,
    change,
    undo: !!state.past.length,
    redo: !!state.future.length,
    maskNow: () => run((v) => v + 1),
    report: current?.report,
    error: current?.error,
    busy: !current,
  };
}
