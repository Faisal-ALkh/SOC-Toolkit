import { useEffect, useMemo, useRef, useState, type DragEvent } from "react";
import {
  ArrowLeftRight,
  Expand,
  ScanLine,
  X,
  Play,
  Search,
  Plus,
  ArrowUp,
  ArrowDown,
  ChevronsLeft,
  ChevronsRight,
  GripVertical,
  ListOrdered,
  Layers,
  Clipboard,
  FileOutput,
  Trash2,
  Pause,
  RotateCcw,
  ShieldCheck,
} from "lucide-react";
import { clean, encodings, hex } from "./codec";
import { type Step, bake, groups, formats, maxSteps, strings } from "./recipe";
import type { Row } from "./ioc";
import { Code, Clip, Save, Select, Toggle, useJob } from "./ui";

type Result = ReturnType<typeof bake>;
type Props = { send: (v: string) => void; reset: () => void };
type Item = Step & { id: number };
const views = [
  "Cleaned",
  "Decoded",
  "Hex bytes",
  "Readable strings",
  "Compare",
];
function PaneToggle({
  name,
  count,
  open,
  toggle,
}: {
  name: "Operations" | "Recipe";
  count: number;
  open: boolean;
  toggle: () => void;
}) {
  const label = (open ? "Collapse " : "Expand ") + name;
  return (
    <button
      type="button"
      className="chefPaneToggle"
      title={label}
      aria-label={label}
      aria-expanded={open}
      aria-controls={
        name === "Operations" ? "chef-search chef-ops" : "chef-steps"
      }
      onClick={toggle}
    >
      {open ? <ChevronsLeft /> : <ChevronsRight />}
      {!open && (
        <>
          <span>{name}</span>
          <small>{count}</small>
        </>
      )}
    </button>
  );
}
export function Decoder({ send, reset }: Props) {
  const [input, setInput] = useState(""),
    [recipe, setRecipe] = useState<Item[]>([]),
    [search, setSearch] = useState(""),
    [showOps, setShowOps] = useState(true),
    [showRecipe, setShowRecipe] = useState(true),
    [auto, setAuto] = useState(true),
    [result, setResult] = useState<Result>(),
    [preferredView, setView] = useState("Cleaned"),
    [history, setHistory] = useState<string[]>([]),
    [flags, setFlags] = useState<string[]>([]),
    [lines, setLines] = useState(true),
    [wrap, setWrap] = useState(true),
    [expanded, setExpanded] = useState(false),
    [iocs, setIocs] = useState<string[]>();
  const dialog = useRef<HTMLDialogElement>(null),
    id = useRef(0),
    timer = useRef<number>(undefined);
  const dragged = useRef<string | number | null>(null);
  const job = useJob();
  const raw = result?.text ?? "";
  const binary = result?.step.endsWith("Binary hex");
  const view = binary ? "Hex bytes" : preferredView;
  const cleaned = useMemo(
    () =>
      clean(
        raw,
        flags.filter((f) => f !== "Show hidden"),
      ),
    [raw, flags],
  );
  const shown = useMemo(() => {
    if (!result) return "";
    if (view === "Hex bytes") return binary ? raw : hex(result.bytes);
    if (view === "Readable strings") return strings(cleaned);
    const s = view === "Decoded" ? raw : cleaned;
    return flags.includes("Show hidden") ? clean(s, ["Show hidden"]) : s;
  }, [result, raw, cleaned, flags, view, binary]);
  const found = iocs?.join("\n") ?? "";
  function record(s: string) {
    setHistory((prev) => [s, ...prev].slice(0, 50));
  }
  function invalidate() {
    window.clearTimeout(timer.current);
    job.stop();
    setResult(undefined);
    setIocs(undefined);
  }
  function run() {
    invalidate();
    if (!input) return;
    job.run<Result>({ job: "bake", input, steps: recipe }, (r) => {
      setResult(r);
      record(r.history.join(" → "));
    });
  }
  useEffect(() => {
    if (auto && input) timer.current = window.setTimeout(run, 230);
    return () => window.clearTimeout(timer.current);
  }, [input, recipe, auto]);
  function update(next: Item[]) {
    invalidate();
    setRecipe(next);
  }
  function change(i: number, patch: Partial<Step>) {
    update(recipe.map((x, n) => (n === i ? { ...x, ...patch } : x)));
  }
  function add(op: string, idx = recipe.length) {
    if (recipe.length >= maxSteps) return;
    const next = [...recipe];
    next.splice(idx, 0, { op, id: id.current++ });
    update(next);
  }
  function move(i: number, j: number) {
    const next = [...recipe];
    const [item] = next.splice(i, 1);
    next.splice(j, 0, item);
    update(next);
  }
  function drag(e: DragEvent, source: string | number) {
    dragged.current = source;
    e.dataTransfer.setData("application/x-soc-recipe", "step");
    e.dataTransfer.effectAllowed = typeof source === "number" ? "move" : "copy";
  }
  function drop(e: DragEvent, index: number) {
    e.preventDefault();
    e.stopPropagation();
    const source = dragged.current;
    dragged.current = null;
    if (typeof source === "number") move(source, index);
    if (typeof source === "string") add(source, index);
  }
  function changeFilter(label: string, on: boolean) {
    job.stop();
    setIocs(undefined);
    setFlags(on ? [...flags, label] : flags.filter((x) => x !== label));
    if (view !== "Compare") setView("Cleaned");
    record((on ? "Enabled " : "Disabled ") + label);
  }
  function swap() {
    invalidate();
    setInput(shown);
    setFlags([]);
    setRecipe([]);
    setView("Decoded");
    setAuto(false);
    setResult({
      text: input,
      bytes: new TextEncoder().encode(input),
      history: ["Original input"],
      step: "Swapped",
    });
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
  const q = search.toLowerCase().trim();
  const matches = Object.entries(groups)
    .map(([name, ops]) => ({
      name,
      ops: ops.filter((op) =>
        (name + " " + op + (op === "Auto Decode" ? " PowerShell UTF-16" : ""))
          .toLowerCase()
          .includes(q),
      ),
    }))
    .filter((g) => g.ops.length);
  const operationCount = Object.values(groups).flat().length;
  const bakeControls = (
    <>
      <button className="primary" disabled={!input || job.busy} onClick={run}>
        <Play />
        Bake
      </button>
      <Toggle label="Auto Bake" value={auto} set={setAuto} />
    </>
  );
  return (
    <div className="chef">
      <div className="chefGrid" data-ops={showOps} data-recipe={showRecipe}>
        <section className="chefPalette">
          <div className="chefBar">
            <h2>
              <Layers />
              Operations
            </h2>
            <small>{operationCount}</small>
            <PaneToggle
              name="Operations"
              count={operationCount}
              open={showOps}
              toggle={() => setShowOps(!showOps)}
            />
          </div>
          <div className="chefSearch" id="chef-search" hidden={!showOps}>
            <Search />
            <input
              type="search"
              aria-label="Search operations"
              placeholder="Search operations"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && matches.length) add(matches[0].ops[0]);
              }}
            />
          </div>
          <div className="chefOps" id="chef-ops" hidden={!showOps}>
            {matches.map(({ name, ops }) => (
              <div key={name}>
                <h3>{name}</h3>
                {ops.map((op) => (
                  <button
                    key={op}
                    draggable
                    disabled={recipe.length >= maxSteps}
                    onDragStart={(e) => drag(e, op)}
                    onDragEnd={() => (dragged.current = null)}
                    onClick={() => add(op)}
                  >
                    <GripVertical />
                    {op}
                    <Plus />
                  </button>
                ))}
              </div>
            ))}
            {!matches.length && <p>No matching operations</p>}
          </div>
        </section>
        <section
          className="chefRecipe"
          onDragOver={(e) => e.preventDefault()}
          onDrop={(e) => drop(e, recipe.length)}
        >
          <div className="chefBar">
            <h2>
              <ListOrdered />
              Recipe
            </h2>
            <button
              aria-label="Clear recipe"
              title="Clear recipe"
              disabled={!recipe.length}
              onClick={() => update([])}
            >
              <Trash2 />
            </button>
            <PaneToggle
              name="Recipe"
              count={recipe.length}
              open={showRecipe}
              toggle={() => setShowRecipe(!showRecipe)}
            />
          </div>
          <div className="chefSteps" id="chef-steps" hidden={!showRecipe}>
            {recipe.map(
              ({ op, charset = "Auto", depth = 1, disabled, id }, i) => {
                const encode = groups.Encode.includes(op);
                return (
                  <div
                    className={"chefStep" + (disabled ? " paused" : "")}
                    key={id}
                    draggable
                    onDragStart={(e) => drag(e, i)}
                    onDragEnd={() => (dragged.current = null)}
                    onDrop={(e) => drop(e, i)}
                  >
                    <div className="chefTitle">
                      <GripVertical />
                      <span>{i + 1}</span>
                      {op}
                    </div>
                    <div className="chefTools">
                      <button
                        title="Move up"
                        aria-label={"Move " + op + " up"}
                        disabled={!i}
                        onClick={() => move(i, i - 1)}
                      >
                        <ArrowUp />
                      </button>
                      <button
                        title="Move down"
                        aria-label={"Move " + op + " down"}
                        disabled={i === recipe.length - 1}
                        onClick={() => move(i, i + 1)}
                      >
                        <ArrowDown />
                      </button>
                      <button
                        title={disabled ? "Enable" : "Disable"}
                        aria-label={(disabled ? "Enable " : "Disable ") + op}
                        onClick={() => change(i, { disabled: !disabled })}
                      >
                        {disabled ? <Play /> : <Pause />}
                      </button>
                      <button
                        title="Remove step"
                        aria-label={"Remove " + op}
                        onClick={() =>
                          update(recipe.filter((x) => x.id !== id))
                        }
                      >
                        <X />
                      </button>
                    </div>
                    {Object.hasOwn(formats, op) && !disabled && (
                      <div className="chefOptions">
                        <Select
                          label="Character encoding"
                          list={encode ? encodings : [...encodings, "Binary"]}
                          value={charset}
                          set={(charset) => change(i, { charset })}
                        />
                        {!encode && charset !== "Binary" && (
                          <Select
                            label="Max layers"
                            value={String(depth)}
                            list={["1", "2", "3", "4", "5"]}
                            set={(v) => change(i, { depth: Number(v) })}
                          />
                        )}
                      </div>
                    )}
                    {disabled && <small>Disabled</small>}
                  </div>
                );
              },
            )}
            {!recipe.length ? (
              <div className="chefEmpty">
                <ListOrdered />
                <strong>Start a recipe</strong>
                <p>
                  Click or drag operations here. Steps run from top to bottom.
                </p>
                <button onClick={() => add("Auto Decode")}>
                  Try Auto Decode
                </button>
                <small>Recognizes PowerShell -enc and nested encodings.</small>
              </div>
            ) : (
              <small className="chefHint">
                {recipe.length < maxSteps
                  ? "Drop another operation here"
                  : "20-step limit reached"}
              </small>
            )}
          </div>
          {showRecipe && <div className="chefBake">{bakeControls}</div>}
        </section>
        <div className="chefEditors">
          <section className="chefInput">
            <div className="chefBar">
              <h2>
                <Clipboard />
                Input
              </h2>
              <small>{input.length.toLocaleString()} / 500,000</small>
              <button
                aria-label="Clear input"
                title="Clear input"
                disabled={!input}
                onClick={() => {
                  invalidate();
                  setInput("");
                }}
              >
                <Trash2 />
              </button>
            </div>
            <textarea
              aria-label="Original"
              spellCheck={false}
              autoCapitalize="off"
              autoComplete="off"
              wrap={wrap ? "soft" : "off"}
              value={input}
              onChange={(e) => {
                invalidate();
                setInput(e.target.value);
              }}
              placeholder="Paste text, encoded data or a PowerShell command…"
            />
            <div className="chefTools">
              <Clip data={input} label="Copy original" />
              <Save file="original.txt" data={input} />
              <button
                title="Swap and clear recipe"
                disabled={!shown || job.busy || shown.length > 500000}
                onClick={swap}
              >
                <ArrowLeftRight />
                Swap
              </button>
              {!showRecipe && bakeControls}
            </div>
          </section>
          <section className="chefOutput">
            <div className="chefBar">
              <h2>
                <FileOutput />
                Output
              </h2>
              {binary ? (
                <strong>Hex bytes</strong>
              ) : (
                <Select label="View" list={views} value={view} set={setView} />
              )}
              <button
                aria-label="Full screen"
                title="Expand output"
                disabled={!result}
                onClick={() => {
                  setExpanded(true);
                  dialog.current?.showModal();
                }}
              >
                <Expand />
              </button>
            </div>
            {job.error && !result ? (
              <p role="alert">{job.error}</p>
            ) : result ? (
              <>
                {output}
                <small role="status">
                  {result.history.join(" → ")} ·{" "}
                  {result.bytes.length.toLocaleString()} bytes
                </small>
              </>
            ) : (
              <div className="chefPlaceholder" role="status">
                {job.busy
                  ? "Processing…"
                  : auto
                    ? "Your result will appear here."
                    : "Select Bake to run your recipe."}
              </div>
            )}
            <div className="chefTools">
              <Clip data={shown} />
              <Save data={shown} file="output.txt" />
              <Toggle label="Line numbers" value={lines} set={setLines} />
              <Toggle label="Wrap" value={wrap} set={setWrap} />
            </div>
            <dialog
              ref={dialog}
              onClose={() => setExpanded(false)}
              aria-label="Full screen output"
            >
              <section>
                <div className="chefBar">
                  <h2>{view}</h2>
                  <Clip data={shown} />
                  <Save data={shown} file="output.txt" />
                  <button onClick={() => dialog.current?.close()}>
                    <X />
                    Close
                  </button>
                </div>
                {expanded && output}
              </section>
            </dialog>
          </section>
        </div>
      </div>
      <section className="chefFooter">
        <div className="chefTools">
          <button
            disabled={!cleaned || job.busy || binary}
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
          <small>
            <ShieldCheck />
            Processed locally
          </small>
          <button
            onClick={() => {
              job.stop();
              reset();
            }}
          >
            <RotateCcw />
            Clear
          </button>
        </div>
        {result && job.error && <p role="alert">{job.error}</p>}
        {iocs && (
          <>
            <p role="status">{iocs.length} unique indicators in cleaned text</p>
            {found && <Code text={found} />}
          </>
        )}
        <details>
          <summary>Output cleanup</summary>
          <fieldset className="row" disabled={binary || job.busy}>
            {groups.Cleanup.map((label) => (
              <Toggle
                key={label}
                label={label}
                value={flags.includes(label)}
                set={(v) => changeFilter(label, v)}
              />
            ))}
          </fieldset>
          <p>
            Compare shows the effect of these filters on your recipe result.
            Remove NUL preserves literal <code>{"\\x00"}</code> text.
          </p>
        </details>
        <details>
          <summary>Operation history ({history.length})</summary>
          {history.length ? (
            <ol>
              {history.map((s, i) => (
                <li key={i}>{s}</li>
              ))}
            </ol>
          ) : (
            <p>No operations yet.</p>
          )}
        </details>
      </section>
    </div>
  );
}
