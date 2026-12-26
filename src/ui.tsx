import { useState, useEffect, useRef } from "react";
import { Copy, Check, Download } from "lucide-react";
export function useJob() {
  const worker = useRef<Worker | null>(null);
  const [busy, setBusy] = useState(false),
    [error, err] = useState("");
  function stop() {
    worker.current?.terminate();
    worker.current = null;
    setBusy(false);
    err("");
  }
  useEffect(
    () => () => {
      worker.current?.terminate();
      worker.current = null;
    },
    [],
  );
  function run<T>(data: unknown, done: (x: T) => void) {
    stop();
    setBusy(true);
    const w = new Worker(new URL("./jobs.ts", import.meta.url), {
      type: "module",
    });
    worker.current = w;
    w.onmessage = (e) => {
      if (w !== worker.current) return;
      stop();
      if (e.data.error) err(e.data.error);
      else done(e.data);
    };
    w.onerror = (e) => {
      e.preventDefault();
      if (w !== worker.current) return;
      stop();
      err("Operation failed. Check input size and format.");
    };
    w.postMessage(data);
  }
  return { busy, error, run, stop, err };
}
export function Select({
  label,
  value,
  set,
  list,
}: {
  label: string;
  value: string;
  set: (x: string) => void;
  list: string[];
}) {
  return (
    <label>
      {label}
      <select
        aria-label={label}
        value={value}
        onChange={(e) => set(e.target.value)}
      >
        {list.map((x) => (
          <option key={x} value={x}>
            {x || "Choose…"}
          </option>
        ))}
      </select>
    </label>
  );
}
export function Input({
  label,
  value,
  set,
  type = "text",
}: {
  label: string;
  value: string | number;
  set: (x: string) => void;
  type?: string;
}) {
  return (
    <label>
      {label}
      <input
        type={type}
        step={type === "datetime-local" ? 1 : undefined}
        value={value}
        onChange={(e) => set(e.target.value)}
      />
    </label>
  );
}
export function Toggle({
  label,
  value,
  set,
}: {
  label: string;
  value: boolean;
  set: (x: boolean) => void;
}) {
  return (
    <label className="toggle">
      <input
        type="checkbox"
        checked={value}
        onChange={(e) => set(e.target.checked)}
      />
      {label}
    </label>
  );
}
export function download(data: string, file: string) {
  const url = URL.createObjectURL(
      new Blob([data], { type: "text/plain;charset=utf-8" }),
    ),
    a = document.createElement("a");
  a.href = url;
  a.download = file;
  a.click();
  URL.revokeObjectURL(url);
}
export function Save({
  data,
  file = "results.txt",
  label = "TXT",
}: {
  data: string;
  file?: string;
  label?: string;
}) {
  return (
    <button onClick={() => download(data, file)} disabled={!data}>
      <Download />
      {label}
    </button>
  );
}
export function Clip({
  data,
  label = "Copy",
  keep = false,
  after,
}: {
  data: string;
  label?: string;
  keep?: boolean;
  after?: () => void;
}) {
  const [msg, setMsg] = useState("");
  useEffect(() => {
    setMsg("");
  }, [data]);
  useEffect(() => {
    if (msg && !keep) {
      const t = setTimeout(() => setMsg(""), 1800);
      return () => clearTimeout(t);
    }
  }, [msg, keep]);
  async function copy() {
    try {
      await navigator.clipboard.writeText(data);
    } catch {
      const a = document.createElement("textarea"),
        prev = document.activeElement as HTMLElement;
      a.value = data;
      // A modal makes everything outside it inert, including clipboard helpers.
      (prev?.closest("dialog[open]") ?? document.body).append(a);
      a.style.position = "fixed";
      a.style.opacity = "0";
      a.select();
      let ok = false;
      try {
        ok = document.execCommand("copy");
      } catch {
        ok = false;
      } finally {
        a.remove();
        prev?.focus({ preventScroll: true });
      }
      if (!ok) return setMsg("Copy failed");
    }
    setMsg("Copied");
    after?.();
  }
  return (
    <button aria-live="polite" disabled={!data} onClick={copy}>
      {msg === "Copied" ? <Check /> : <Copy />}
      {msg || label}
    </button>
  );
}
export function Code({
  text,
  lines = false,
  wrap = true,
  limit = 60000,
}: {
  text: string;
  lines?: boolean;
  wrap?: boolean;
  limit?: number;
}) {
  const split = text.slice(0, limit).split("\n", 1201);
  const preview = split.slice(0, 1200);
  return (
    <pre tabIndex={0} className={wrap ? "wrap" : ""}>
      {preview.map((line, i) => (
        <div key={i}>
          {lines && (
            <small className="line-no" aria-hidden="true">
              {i + 1}{" "}
            </small>
          )}
          {line
            .split(
              /("(?:[^"\\]|\\.)*"|\b(?:OR|AND|NOT|index|earliest|latest|sort|table|function|return|if|else|while|foreach|param|try|catch|throw|switch|Write-Output|Write-Host)\b)/gi,
            )
            .map((x, j) =>
              j % 2 ? (
                <span
                  key={j}
                  className={x.startsWith('"') ? "literal" : "accent"}
                >
                  {x}
                </span>
              ) : (
                x
              ),
            )}
          {"\n"}
        </div>
      ))}
      {text.length > limit || split.length > 1200
        ? "… Preview limited. Copy or download for full output."
        : ""}
    </pre>
  );
}
