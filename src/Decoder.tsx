import { useMemo, useRef, useState } from "react";
import { ArrowLeftRight, Expand, ScanLine, X, Play } from "lucide-react";
import { clean, decode, encodings, hex } from "./codec";
import { formats, type Config } from "./config";
import type { Row } from "./ioc";
import { Code, Clip, Save, Select, Toggle, useJob } from "./ui";

type Result = ReturnType<typeof decode>;
type Props = { c: Config; send: (v: string) => void; reset: () => void };

const filters = [
  "Remove NUL",
  "Normalize EOL",
  "Trim spaces",
  "Join lines",
  "Show hidden",
];
const views = [
  "Cleaned",
  "Decoded",
  "Hex bytes",
  "Readable strings",
  "Compare",
];
function cleanView(text: string, flags: string[]) {
  return clean(
    text,
    flags.filter((flag) => flag !== "Show hidden"),
  );
}

export function Decoder({ c, send, reset }: Props) {
  const [input, setInput] = useState("");
  const [format, setFormat] = useState("");
  const [charset, setCharset] = useState("Auto");
  const [depth, setDepth] = useState("1");
  const [result, setResult] = useState<Result>();
  const [view, setView] = useState("Cleaned");
  const [history, setHistory] = useState<string[]>([]);
  const [flags, setFlags] = useState<string[]>([]);
  const [lines, setLines] = useState(true);
  const [wrap, setWrap] = useState(true);
  const [expanded, setExpanded] = useState(false);
  const [iocs, setIocs] = useState<string[]>();
  const dialog = useRef<HTMLDialogElement>(null);
  const job = useJob();
  const f = format || c.format;
  const encoding = f.startsWith("Encode");
  const plain = f === "Plain text";
  const binary = !plain && !encoding && charset === "Binary";
  const action = encoding ? "Encode" : plain ? "Clean text" : "Decode";
  const raw = result?.text ?? "";
  const cleaned = useMemo(() => cleanView(raw, flags), [raw, flags]);
  const shown = useMemo(() => {
    if (!result) return "";
    if (view === "Hex bytes")
      return result.step.endsWith("Binary hex") ? raw : hex(result.bytes);
    if (view === "Readable strings")
      return (cleaned.match(/[^\p{Cc}\p{Cf}\p{Cs}\uFFFD]{4,}/gu) || []).join(
        "\n",
      );
    const s = view === "Decoded" ? raw : cleaned;
    return flags.includes("Show hidden") ? clean(s, ["Show hidden"]) : s;
  }, [result, raw, cleaned, flags, view]);
  const found = iocs?.join("\n") ?? "";
  function record(s: string) {
    setHistory((prev) => [s, ...prev].slice(0, 50));
  }
  function invalidate() {
    job.stop();
    setResult(undefined);
    setIocs(undefined);
  }
  function run() {
    invalidate();
    job.run<Result>(
      { job: "decode", input, f, e: charset, depth: Number(depth) },
      (r) => {
        setResult(r);
        setView(r.step.endsWith("Binary hex") ? "Hex bytes" : "Cleaned");
        record(r.history.join(" / "));
      },
    );
  }
  function changeFilter(label: string, on: boolean) {
    job.stop();
    setIocs(undefined);
    setFlags(on ? [...flags, label] : flags.filter((x) => x !== label));
    if (view !== "Compare") setView("Cleaned");
    record((on ? "Enabled " : "Disabled ") + label);
  }
  function swap() {
    const before = input;
    setInput(shown);
    setResult({
      text: before,
      bytes: new TextEncoder().encode(before),
      history: ["Swapped · original as UTF-8"],
      step: "Swapped",
    });
    setIocs(undefined);
    setFlags([]);
    setView("Decoded");
    setFormat(encoding ? f.slice(7) : view === "Hex bytes" ? "Hex" : "Auto");
    if (!encoding) setCharset("Auto");
    record("Swapped input and output");
  }
  const output = (
    <>
      {view === "Compare" && (
        <>
          <h3>Before cleanup</h3>
          <Code
            text={
              flags.includes("Show hidden") ? clean(raw, ["Show hidden"]) : raw
            }
            lines={lines}
            wrap={wrap}
          />
          <h3>After cleanup</h3>
          <p>
            {raw === cleaned
              ? "No changes"
              : raw.length + " → " + cleaned.length + " characters"}
          </p>
        </>
      )}
      <Code text={shown} lines={lines} wrap={wrap} />
      {result && view === "Readable strings" && !shown && (
        <p>No readable sequences of four or more characters.</p>
      )}
    </>
  );
  return (
    <>
      <section>
        <div className="row">
          <Select
            label="Format"
            list={[...formats, "Plain text"]}
            value={f}
            set={(v) => {
              invalidate();
              if (charset === "Binary") setCharset("Auto");
              setFormat(v);
            }}
          />
          {!plain && (
            <Select
              label="Character encoding"
              list={encoding ? encodings : [...encodings, "Binary"]}
              value={charset}
              set={(v) => {
                invalidate();
                setCharset(v);
              }}
            />
          )}
          {!encoding && !plain && !binary && (
            <Select
              label="Max layers"
              list={["1", "2", "3", "4", "5"]}
              value={depth}
              set={(v) => {
                invalidate();
                setDepth(v);
              }}
            />
          )}
          <button
            className="primary"
            onClick={run}
            disabled={!input || job.busy}
          >
            <Play />
            {action}
          </button>
          <button
            title="Use the visible output as input"
            disabled={!shown || job.busy || shown.length > 500000}
            onClick={swap}
          >
            <ArrowLeftRight />
            Swap
          </button>
          <button
            onClick={() => {
              job.stop();
              reset();
            }}
          >
            Clear
          </button>
        </div>
        <p>
          {plain
            ? "Apply cleanup directly to the original text."
            : binary
              ? "Binary displays the original bytes as hex. PowerShell arguments always use UTF-16LE."
              : "Auto recognizes PowerShell -enc and -EncodedCommand as UTF-16LE. Choose a format to override ambiguous hex or Base64."}
        </p>
        {job.busy && <p role="status">Processing…</p>}
        {job.error && <p role="alert">{job.error}</p>}
      </section>
      <div className="grid lg:grid-cols-2 gap-4">
        <section className="min-w-0">
          <h2>Original</h2>
          <textarea
            aria-label="Original"
            autoComplete="off"
            spellCheck={false}
            autoCapitalize="off"
            wrap={wrap ? "soft" : "off"}
            rows={12}
            style={{ minHeight: "16rem" }}
            value={input}
            placeholder="Paste encoded data, a PowerShell command or text to encode…"
            onChange={(e) => {
              invalidate();
              setInput(e.target.value);
            }}
          />
          <div className="row">
            <small>{input.length.toLocaleString()} / 500,000 characters</small>
            <Clip data={input} label="Copy original" />
            <Save file="original.txt" data={input} />
          </div>
        </section>
        <section className="min-w-0">
          <div className="row">
            <h2>Output</h2>
            {result?.step.endsWith("Binary hex") ? (
              <strong>Hex bytes</strong>
            ) : (
              <Select label="View" value={view} list={views} set={setView} />
            )}
            <button
              title="Expand output"
              aria-label="Full screen"
              disabled={!result}
              onClick={() => {
                setExpanded(true);
                dialog.current?.showModal();
              }}
            >
              <Expand />
            </button>
          </div>
          {result ? (
            <>
              <p role="status">
                {result.history.join(" / ")} ·{" "}
                {result.bytes.length.toLocaleString()} bytes
              </p>
              {output}
            </>
          ) : (
            <p>Run {action} to view the result.</p>
          )}
          <div className="row">
            <Toggle label="Line numbers" value={lines} set={setLines} />
            <Toggle label="Wrap" value={wrap} set={setWrap} />
            <Clip data={shown} />
            <Save data={shown} file="output.txt" />
          </div>
          <dialog
            ref={dialog}
            onClose={() => setExpanded(false)}
            aria-label="Full screen output"
            className="m-auto w-[96vw] max-w-none h-[94vh] backdrop:bg-black/60 [&_pre]:max-h-none"
            style={{ background: "inherit", color: "inherit" }}
          >
            <section className="min-h-full">
              <div className="row">
                <h2>{view}</h2>
                <button onClick={() => dialog.current?.close()}>
                  <X />
                  Close
                </button>
                <Clip data={shown} />
                <Save data={shown} file="output.txt" />
              </div>
              {expanded && output}
            </section>
          </dialog>
        </section>
      </div>
      <section>
        <h2>Text cleanup</h2>
        <fieldset
          className="row"
          disabled={result?.step.endsWith("Binary hex")}
        >
          {filters.map((label) => (
            <Toggle
              key={label}
              label={label}
              value={flags.includes(label)}
              set={(x) => changeFilter(label, x)}
            />
          ))}
        </fieldset>
        <p>
          Remove NUL affects actual U+0000 characters only. Literal{" "}
          <code>{"\\x00"}</code> stays intact. Hex shows the final layer’s bytes
          before cleanup.
        </p>
        <div className="row">
          <button
            disabled={
              !cleaned || job.busy || result?.step.endsWith("Binary hex")
            }
            title="Extract indicators from cleaned text"
            onClick={() =>
              job.run<Row[]>({ input: cleaned, mixed: true }, (rows) => {
                const indicators = rows
                  .filter((row) => row.type !== "Invalid")
                  .map((row) => row.value);
                setIocs(indicators);
                record("Extracted " + indicators.length + " unique indicators");
              })
            }
          >
            <ScanLine />
            Extract IOCs
          </button>
          <button disabled={!found || job.busy} onClick={() => send(found)}>
            Send to IOC Sweep
          </button>
        </div>
        {iocs && (
          <>
            <p role="status">{iocs.length} unique indicators in cleaned text</p>
            {found && <Code text={found} />}
          </>
        )}
        <details>
          <summary>Operation history ({history.length})</summary>
          {history.length ? (
            <ol>
              {history.map((line, i) => (
                <li key={i}>{line}</li>
              ))}
            </ol>
          ) : (
            <p>No operations yet.</p>
          )}
        </details>
      </section>
    </>
  );
}
