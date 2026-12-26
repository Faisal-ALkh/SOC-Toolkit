import { useState, useRef, useEffect } from "react";
import { ScanLine, Play, Trash2, Pencil } from "lucide-react";
import { classify, merge, type Row } from "./ioc";
import { initial, bounds, local } from "./time";
import { ranges, zones } from "./config";
import { options } from "./query";
import { Input, Toggle, Select, Clip, Save, useJob, Code } from "./ui";
import { Table, Mappings, type Props } from "./settings";
type Group = { p: string; queries: { count: number; text: string }[] };
function repeated(value: string, zone: string) {
  if (!value) return false;
  try {
    return local(value, zone, "earlier") !== local(value, zone, "later");
  } catch {
    return false;
  }
}
export function Sweep({
  c,
  patch,
  seed,
  reset,
}: Props & { seed: string; reset: () => void }) {
  const [input, setInput] = useState(seed),
    [fmt, setFmt] = useState(""),
    [mixed, setMixed] = useState(false),
    [rows, setRows] = useState<Row[]>([]),
    [q, setQ] = useState(""),
    [filter, setFilter] = useState("All"),
    [page, setPage] = useState(0),
    [priv, setPriv] = useState(false),
    [internal, setInternal] = useState(false),
    [edit, setEdit] = useState(""),
    [at, setAt] = useState<Row>(),
    [o, setO] = useState(options),
    [time, setTime] = useState(initial),
    [timed, setTimed] = useState(false),
    [range, setRange] = useState(""),
    [groups, setGroups] = useState<Group[]>([]),
    [version, setVersion] = useState(0);
  const job = useJob(),
    file = useRef(0),
    editor = useRef<HTMLDivElement>(null);
  useEffect(() => {
    job.stop();
    setGroups([]);
  }, [
    c.siem,
    timed,
    timed ? c.zone : null,
    timed ? c.range : null,
    c.count,
    c.index,
    timed ? c.stamp : null,
    c.Splunk,
    c.Elastic,
    c.table,
    c.sort,
    c.preset,
    c.presets,
    c.layout,
    time,
    range,
    o,
    priv,
    internal,
  ]);
  useEffect(() => {
    if (at) editor.current?.querySelector("input")?.focus();
  }, [at]);
  const [copied, mark] = useState<string[]>([]);
  const [snapshot, snap] = useState<number>();
  const preset = c.range === "Unrestricted" ? initial.range : c.range;
  const t = {
    ...time,
    zone: c.zone,
    range: timed ? range || preset : "Unrestricted",
    first: time.zone === c.zone ? time.first : "",
    last: time.zone === c.zone ? time.last : "",
  };
  const repeatedStart =
    ["Start until now", "Custom"].includes(t.range) &&
    repeated(t.start, c.zone);
  const repeatedEnd = t.range === "Custom" && repeated(t.end, c.zone);
  let windowTime: ReturnType<typeof bounds> = null,
    problem = "";
  try {
    windowTime = bounds(t, groups.length ? snapshot : undefined);
  } catch (e) {
    problem = (e as Error).message;
  }
  const total = rows.reduce((s, x) => s + x.origins.length, 0);
  const reason = (x: Row) =>
    x.type === "Invalid"
      ? "Invalid"
      : x.off
        ? "Manual"
        : priv && x.scope === "Private"
          ? "Private IP"
          : internal && x.scope === "Internal"
            ? "Internal"
            : "";
  const chosen = rows.filter((x) => !reason(x)),
    values = chosen.map((x) => x.value).join("\n");
  const types = [...new Set(rows.map((x) => x.type))];
  const searchText = q.toLowerCase().trim();
  const filtered = rows.filter(
    (x) =>
      (filter === "All" ||
        filter === x.type ||
        (filter === "Excluded" && reason(x)) ||
        (filter === "Selected" && !reason(x)) ||
        (filter === "Private" && x.scope === "Private") ||
        (filter === "Internal" && x.scope === "Internal") ||
        (filter === "Duplicates" && x.origins.length > 1) ||
        (filter === "Ambiguous" && x.issue && x.type !== "Invalid")) &&
      (x.value.toLowerCase().includes(searchText) ||
        x.origins.some((y) => y.original.toLowerCase().includes(searchText))),
  );
  const hosts = [...new Set(rows.flatMap((x) => (x.host ? [x.host] : [])))];
  const pageNo = Math.min(
    page,
    Math.max(0, Math.ceil(filtered.length / 50) - 1),
  );
  function update(a: Row[]) {
    job.stop();
    setRows(a);
    setGroups([]);
    setEdit("");
    setAt(undefined);
    if (types.includes(filter) && !a.some((x) => x.type === filter))
      setFilter("All");
  }
  function selectFiltered(off: boolean) {
    const matched = new Set(filtered);
    update(
      rows.map((x) =>
        matched.has(x) && !reason({ ...x, off: false }) ? { ...x, off } : x,
      ),
    );
  }
  function generate() {
    mark([]);
    const now = Math.floor(Date.now() / 1000);
    snap(now);
    setGroups([]);
    setVersion(version + 1);
    job.run<Group[]>(
      {
        job: "render",
        rows: chosen,
        c,
        o,
        t: bounds(t, now),
        platforms: c.siem === "Both" ? ["Splunk", "Elastic"] : [c.siem],
      },
      setGroups,
    );
  }
  return (
    <>
      <section>
        <div className="row">
          <h2>1 &nbsp; Collect indicators</h2>
          <Toggle
            label="Mixed logs"
            value={mixed}
            set={(x) => {
              setMixed(x);
              update([]);
            }}
          />
        </div>
        <p>
          {mixed
            ? "Extract indicators from log entries and key/value pairs."
            : "Separate URLs with spaces or new lines to keep punctuation intact."}
        </p>
        <textarea
          aria-label="Indicators"
          spellCheck={false}
          maxLength={2000000}
          placeholder="Paste IPs, domains, URLs, emails, hashes or logs…"
          onPaste={(e) => {
            const text = e.clipboardData.getData("text/plain");
            if (text.length < 50000 && input.length <= 50000) return;
            e.preventDefault();
            const { selectionStart, selectionEnd } = e.currentTarget;
            const next =
              input.length > 50000
                ? text
                : input.slice(0, selectionStart) +
                  text +
                  input.slice(selectionEnd);
            if (next.length > 2000000)
              return job.err("Input exceeds two million characters");
            file.current++;
            setInput(next);
            setFmt("");
            update([]);
          }}
          readOnly={input.length > 50000}
          value={input.length > 50000 ? input.slice(0, 5000) : input}
          onChange={(e) => {
            file.current++;
            setInput(e.target.value);
            setFmt("");
            update([]);
          }}
        />
        <div className="row">
          {input.length > 50000 && (
            <p>
              Showing the first 5,000 of {input.length.toLocaleString()}{" "}
              characters. Extraction uses all input. Paste to replace or reset
              to edit.
            </p>
          )}
          <label>
            TXT, LOG, CSV or JSON · 2 MB
            <input
              type="file"
              accept=".txt,.log,.csv,.json"
              onChange={async (e) => {
                const f = e.target.files?.[0];
                e.target.value = "";
                if (!f) return;
                const id = ++file.current;
                if (f.size > 2000000 || !/\.(txt|log|csv|json)$/i.test(f.name))
                  return job.err("Unsupported file or larger than 2 MB");
                try {
                  const s = await f.text();
                  if (file.current === id) {
                    setFmt(f.name.split(".").pop()!.toLowerCase());
                    setInput(s);
                    update([]);
                  }
                } catch {
                  job.err("Cannot read file");
                }
              }}
            />
          </label>
          <button
            className="primary"
            disabled={!input || job.busy}
            onClick={() =>
              job.run<Row[]>({ input, mixed, format: fmt }, (x) => {
                update(x);
                setPage(0);
                setQ("");
                setFilter("All");
                if (!x.length) job.err("No candidates found");
              })
            }
          >
            <ScanLine />
            Extract IOCs
          </button>
          <button onClick={reset}>Reset</button>
        </div>
        {rows.length > 0 && (
          <div className="row" ref={editor}>
            <Input
              label={at ? "Edit indicator" : "Add indicator"}
              value={edit}
              set={setEdit}
            />
            <button
              disabled={!edit.trim() || edit.length > 8192}
              onClick={() => {
                const x = classify(edit.trim());
                if (at) {
                  x.origins = at.origins;
                  x.off = at.off;
                }
                update(
                  merge(
                    at ? rows.map((y) => (y === at ? x : y)) : [...rows, x],
                  ),
                );
              }}
            >
              {at ? "Apply" : "Add"}
            </button>
            {at && (
              <button
                onClick={() => {
                  setEdit("");
                  setAt(undefined);
                }}
              >
                Cancel edit
              </button>
            )}
          </div>
        )}
        {rows.length > 0 && (
          <>
            <div className="row">
              {[
                total + " occurrences",
                rows.length + " unique",
                total - rows.length + " duplicates",
                ...types
                  .filter((t) => t !== "Invalid")
                  .map(
                    (t) => rows.filter((x) => x.type === t).length + " " + t,
                  ),
                rows.filter((x) => x.type === "Invalid").length + " invalid",
                rows.filter((x) => x.issue && x.type !== "Invalid").length +
                  " ambiguous",
                rows.filter((x) => x.scope === "Private").length + " private",
                rows.length - chosen.length + " excluded",
                chosen.length + " selected",
              ].map((v) => (
                <span className="chip" key={v}>
                  {v}
                </span>
              ))}
            </div>
            <div className="row">
              <Input
                label="Search"
                value={q}
                set={(x) => {
                  setQ(x);
                  setPage(0);
                }}
              />
              <Select
                label="Filter"
                list={[
                  "All",
                  "Selected",
                  "Excluded",
                  "Ambiguous",
                  "Private",
                  "Internal",
                  "Duplicates",
                  ...types,
                ]}
                value={filter}
                set={(x) => {
                  setFilter(x);
                  setPage(0);
                }}
              />
              <Toggle
                label="Exclude private IPs"
                value={priv}
                set={(x) => {
                  setPriv(x);
                  setGroups([]);
                }}
              />
              <Toggle
                label="Exclude internal"
                value={internal}
                set={(x) => {
                  setInternal(x);
                  setGroups([]);
                }}
              />
            </div>
            <div className="row">
              <button
                disabled={
                  !filtered.some((x) => x.off && !reason({ ...x, off: false }))
                }
                onClick={() => selectFiltered(false)}
              >
                Include filtered
              </button>
              <button
                disabled={!filtered.some((x) => !reason(x))}
                onClick={() => selectFiltered(true)}
              >
                Exclude filtered
              </button>
              <small>{filtered.length} matches</small>
            </div>
            {filtered.slice(pageNo * 50, pageNo * 50 + 50).map((x) => (
              <div className="candidate" key={x.value}>
                <input
                  type="checkbox"
                  aria-label={"Select " + x.value}
                  checked={!reason(x)}
                  disabled={!!reason({ ...x, off: false })}
                  onChange={() =>
                    update(
                      rows.map((y) => (x === y ? { ...x, off: !x.off } : y)),
                    )
                  }
                />
                <details>
                  <summary>{x.value}</summary>
                  <Code
                    text={x.origins
                      .map((y) => "L" + y.line + " " + y.original)
                      .join("\n")}
                  />
                </details>
                <small>
                  {x.type} ×{x.origins.length} {x.scope} {x.issue}{" "}
                  {reason(x) && "· Excluded (" + reason(x) + ")"}
                </small>
                <button
                  title="Edit indicator"
                  onClick={() => {
                    setAt(x);
                    setEdit(x.value);
                  }}
                >
                  <Pencil />
                </button>
                <button
                  title="Remove indicator"
                  onClick={() => update(rows.filter((y) => x !== y))}
                >
                  <Trash2 />
                </button>
              </div>
            ))}
            <div className="row">
              {filtered.length > 50 && (
                <>
                  <button
                    disabled={!pageNo}
                    onClick={() => setPage(pageNo - 1)}
                  >
                    Previous
                  </button>
                  {filtered.length} matches · page {pageNo + 1}
                  <button
                    disabled={(pageNo + 1) * 50 >= filtered.length}
                    onClick={() => setPage(pageNo + 1)}
                  >
                    Next
                  </button>
                </>
              )}
              <Clip data={values} label="Copy selected" />
              <Save data={values} file="indicators.txt" />
            </div>
            {!!hosts.length && (
              <details>
                <summary>Derived hosts ({hosts.length})</summary>
                <Code text={hosts.join("\n")} />
                <button
                  onClick={() => {
                    const set = new Set(rows.map((x) => x.value));
                    update([
                      ...rows,
                      ...merge(
                        rows
                          .filter((x) => x.host && !set.has(x.host))
                          .map((x) => ({
                            ...classify(x.host!),
                            origins: x.origins,
                          })),
                      ),
                    ]);
                  }}
                >
                  Include new hosts
                </button>
              </details>
            )}
          </>
        )}
      </section>
      <section onChange={() => setGroups([])}>
        <h2>2 &nbsp; Configure search</h2>
        <div className="row">
          <Select
            label="SIEM"
            list={["Both", "Splunk", "Elastic"]}
            value={c.siem}
            set={(siem) => patch({ siem })}
          />
          <Select
            label="Search"
            list={["Fields", "General", "Combined"]}
            value={o.mode}
            set={(mode) => setO({ ...o, mode })}
          />
          <Select
            label="IP direction"
            value={o.direction}
            list={["Both", "Source", "Destination"]}
            set={(direction) => setO({ ...o, direction })}
          />
          {c.siem !== "Elastic" && (
            <Input
              label="Index"
              value={c.index}
              set={(index) => patch({ index })}
            />
          )}
        </div>
        <div className="row">
          <Toggle
            label="Domain + subdomains"
            value={o.sub}
            set={(sub) => setO({ ...o, sub })}
          />
          {o.sub && c.siem !== "Splunk" && (
            <Toggle
              label="Leading wildcards enabled in Kibana"
              value={o.leading}
              set={(leading) => setO({ ...o, leading })}
            />
          )}
        </div>
        {o.mode !== "Fields" && (
          <small>
            General search uses phrases. IP direction and subdomain matching
            still require fields.
          </small>
        )}
        <Mappings c={c} patch={patch} />
        <div className="row">
          <Toggle label="Add time range" value={timed} set={setTimed} />
          {!timed && (
            <small className="self-center">Set the time in your SIEM.</small>
          )}
        </div>
        {timed && (
          <>
            <div className="row">
              <Select
                label="Time range"
                value={t.range}
                list={ranges.filter((value) => value !== "Unrestricted")}
                set={(x) => {
                  setRange(x);
                  if (x === "Custom") setTime({ ...time, moving: false });
                }}
              />
              <Select
                label="Time zone"
                value={c.zone}
                list={zones}
                set={(zone) => {
                  patch({ zone });
                  setTime({ ...time, first: "", last: "" });
                }}
              />
              {c.siem !== "Splunk" && (
                <Input
                  label="Timestamp field"
                  value={c.stamp}
                  set={(stamp) => patch({ stamp })}
                />
              )}
              {["Start until now", "Custom"].includes(t.range) && (
                <>
                  <Input
                    type="datetime-local"
                    label="Start"
                    value={t.start}
                    set={(start) => setTime({ ...t, start, first: "" })}
                  />
                  {repeatedStart && (
                    <Select
                      label="Repeated start"
                      list={["", "earlier", "later"]}
                      value={t.first}
                      set={(first) => setTime({ ...t, first })}
                    />
                  )}
                </>
              )}
              {t.range === "Custom" ? (
                <>
                  <Input
                    type="datetime-local"
                    label="End"
                    value={t.end}
                    set={(end) => setTime({ ...t, end, last: "" })}
                  />
                  {repeatedEnd && (
                    <Select
                      label="Repeated end"
                      list={["", "earlier", "later"]}
                      value={t.last}
                      set={(last) => setTime({ ...t, last })}
                    />
                  )}
                </>
              ) : (
                t.range !== "Unrestricted" && (
                  <Toggle
                    label="Moving now"
                    value={t.moving}
                    set={(moving) => setTime({ ...t, moving })}
                  />
                )
              )}
            </div>
            {["Start until now", "Custom"].includes(t.range) && (
              <div className="row">
                <Toggle
                  label="End at now"
                  value={t.range === "Start until now"}
                  set={(x) => {
                    setRange(x ? "Start until now" : "Custom");
                    setTime({ ...time, moving: false });
                  }}
                />
                {(repeatedStart || repeatedEnd) && (
                  <small>
                    Choose which occurrence of the repeated hour to use.
                  </small>
                )}
              </div>
            )}
            {t.moving && t.range !== "Unrestricted" && (
              <p>Each batch uses the time when you run it.</p>
            )}
            {windowTime && (
              <p>
                {groups.length && !t.moving ? "Generated interval" : "Preview"}{" "}
                · inclusive start → exclusive end
                <br />
                {windowTime.label}
                <br />
                {windowTime.from} → {windowTime.to} (UTC)
              </p>
            )}
            {problem && <p role="alert">{problem}</p>}
          </>
        )}
        <Table c={c} patch={patch} />
        <div className="row">
          {["range", "number"].map((type) => (
            <label key={type}>
              {type === "range" ? "Split searches" : "Batches"}
              <input
                type={type}
                min="1"
                max="10"
                value={c.count}
                onChange={(e) =>
                  patch({
                    count: Math.max(
                      1,
                      Math.min(10, Math.floor(+e.target.value)),
                    ),
                  })
                }
              />
            </label>
          ))}
          <Input
            label="Max IOCs per query (optional)"
            type="number"
            value={o.max}
            set={(max) => setO({ ...o, max })}
          />
        </div>
        <button
          className="primary"
          disabled={!chosen.length || !!problem || job.busy}
          onClick={generate}
        >
          <Play />
          {groups.length ? "Regenerate" : "Generate queries"}
        </button>
      </section>
      {job.busy && <p role="status">Processing…</p>}
      {job.error && <p role="alert">{job.error}</p>}
      {job.error.includes("General") && (
        <button
          onClick={() =>
            setO({ ...o, mode: "General", direction: "Both", sub: false })
          }
        >
          Use General search for all indicators and both directions
        </button>
      )}
      {groups.map(({ p, queries }) => {
        const all = queries.map((x) => x.text).join("\n\n\n");
        return (
          <section key={p + version}>
            <h2>{p === "Elastic" ? "Elastic KQL" : "Splunk SPL"}</h2>
            {p === "Elastic" && (
              <p>
                {timed
                  ? "The Kibana time picker can narrow results further."
                  : "Set the time in Kibana Discover."}
              </p>
            )}
            {p === "Elastic" &&
              Object.values(c.Elastic).some((v) => v.includes("~")) && (
                <p>
                  Mappings marked ~ use analyzed phrase matching. Verify that
                  those fields are searchable in this data view.
                </p>
              )}
            <div className="row">
              <Clip
                label="Copy All"
                data={all}
                after={() => mark([...copied, p])}
              />
              <Save label="Download All" data={all} file={p + ".txt"} />
            </div>
            {queries.map(({ count, text }, i) => (
              <article key={i}>
                <div className="row">
                  <strong>
                    Batch {i + 1} · {count} IOCs · {text.length} characters
                  </strong>
                  <Clip
                    data={text}
                    label={copied.includes(p) ? "Copied" : "Copy"}
                    keep
                  />
                  <Save file={p + "-" + (i + 1) + ".txt"} data={text} />
                </div>
                {text.length > c.threshold && (
                  <p role="alert">Long query. Environment limits vary.</p>
                )}
                <Code text={text} limit={3500} />
                <details>
                  <summary>Expand full query</summary>
                  <pre className="wrap expanded">{text}</pre>
                </details>
              </article>
            ))}
          </section>
        );
      })}
    </>
  );
}
