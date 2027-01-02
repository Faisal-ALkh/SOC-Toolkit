import { useState, useRef, useEffect, useMemo } from "react";
import {
  ScanLine,
  Play,
  ListFilter,
  Table2,
  Clock3,
  Plus,
  X,
} from "lucide-react";
import { classify, indicatorCategory, merge, type Row } from "./ioc";
import { initial, bounds, local } from "./time";
import { fieldName, splunkIndex, table } from "./query";
import { fields, type Config } from "./config";
import { Input, Toggle, Select, Clip, useJob } from "./ui";
import "./sweep.css";

type Props = { c: Config; patch: (changes: Partial<Config>) => void };
type Group = {
  p: string;
  queries: { count: number; text: string }[];
  error?: string;
};
const presets = [
  ["15m", "15 minutes"],
  ["1h", "1 hour"],
  ["6h", "6 hours"],
  ["12h", "12 hours"],
  ["24h", "24 hours"],
  ["3d", "3 days"],
  ["7d", "7 days"],
  ["30d", "30 days"],
  ["90d", "90 days"],
];
const splitCounts = Array.from({ length: 10 }, (_, i) => i + 1);
const pageSize = 50;

function repeated(value: string, zone: string) {
  if (!value) return false;
  try {
    return local(value, zone, "earlier") !== local(value, zone, "later");
  } catch {
    return false;
  }
}

function TimeRange({
  t,
  set,
}: {
  t: typeof initial;
  set: (x: typeof initial) => void;
}) {
  const custom = t.range === "Custom" || t.range === "Start until now";
  const untilNow = t.range === "Start until now";
  return (
    <div className="sweep-options">
      <div className="row">
        <label>
          Time range
          <select
            aria-label="Time range"
            value={custom ? "Custom" : t.range}
            onChange={(e) =>
              set({
                ...t,
                range:
                  e.target.value === "Custom"
                    ? "Start until now"
                    : e.target.value,
              })
            }
          >
            <option value="Custom">Specific dates</option>
            {presets.map(([v, name]) => (
              <option value={v} key={v}>
                Last {name}
              </option>
            ))}
          </select>
        </label>
        {custom && (
          <>
            <Input
              label="Start"
              type="datetime-local"
              value={t.start}
              set={(start) => set({ ...t, start, first: "" })}
            />
            {repeated(t.start, t.zone) && (
              <Select
                label="Repeated start"
                list={["", "earlier", "later"]}
                value={t.first}
                set={(first) => set({ ...t, first })}
              />
            )}
            {!untilNow && (
              <>
                <Input
                  label="End"
                  type="datetime-local"
                  value={t.end}
                  set={(end) => set({ ...t, end, last: "" })}
                />
                {repeated(t.end, t.zone) && (
                  <Select
                    label="Repeated end"
                    list={["", "earlier", "later"]}
                    value={t.last}
                    set={(last) => set({ ...t, last })}
                  />
                )}
              </>
            )}
            <Toggle
              label="Until now"
              value={untilNow}
              set={(v) =>
                set({ ...t, range: v ? "Start until now" : "Custom" })
              }
            />
          </>
        )}
      </div>
      <small>
        {custom
          ? "Enter times on this device’s clock. The start is included and the end is excluded."
          : t.moving
            ? "The range ends when you run the query."
            : "All batches use the same time range, ending when you generate them."}
      </small>
    </div>
  );
}

function Indexes({
  indexes,
  set,
}: {
  indexes: string[];
  set: (values: string[]) => void;
}) {
  const container = useRef<HTMLDivElement>(null);
  function focus(i: number) {
    requestAnimationFrame(() =>
      container.current?.querySelectorAll("input")[i]?.focus(),
    );
  }
  return (
    <div className="sweep-indexes" ref={container}>
      {indexes.map((value, i) => {
        let invalid = false;
        try {
          splunkIndex(value);
        } catch {
          invalid = true;
        }
        return (
          <div className="sweep-index" key={i}>
            <label>
              Splunk index{i ? " " + (i + 1) : ""}
              <input
                type="text"
                value={value}
                spellCheck={false}
                autoComplete="off"
                autoCapitalize="none"
                placeholder={i ? "index=web_*" : "index=*"}
                aria-invalid={invalid}
                aria-describedby={invalid ? "sweep-index-error" : undefined}
                onChange={(e) => set(indexes.with(i, e.target.value))}
              />
            </label>
            {indexes.length > 1 && (
              <button
                aria-label={"Remove Splunk index " + (i + 1)}
                title="Remove index"
                onClick={() => {
                  set(indexes.filter((_, n) => n !== i));
                  focus(Math.min(i, indexes.length - 2));
                }}
              >
                <X aria-hidden />
              </button>
            )}
            {i === indexes.length - 1 && (
              <button
                aria-label="Add Splunk index"
                title="Add another index with OR"
                onClick={() => {
                  set([...indexes, ""]);
                  focus(indexes.length);
                }}
              >
                <Plus aria-hidden />
              </button>
            )}
          </div>
        );
      })}
    </div>
  );
}

function Columns({
  c,
  patch,
  names,
  set,
}: Props & {
  names: Record<string, string>;
  set: (names: Record<string, string>) => void;
}) {
  const choices = Object.entries(fields);
  const toggles = choices.map(([name, value]) => {
    const selected = c.columns.includes(value);
    const field = names[value] ?? value;
    let invalid = false;
    if (selected) {
      try {
        fieldName(field);
      } catch {
        invalid = true;
      }
    }
    return (
      <div key={value}>
        <Toggle
          label={name}
          value={selected}
          set={(on) =>
            patch({
              columns: on
                ? [...c.columns, value]
                : c.columns.filter((v) => v !== value),
            })
          }
        />
        <input
          type="text"
          aria-label={name + " field name"}
          aria-invalid={invalid}
          autoComplete="off"
          autoCapitalize="none"
          spellCheck={false}
          disabled={!selected}
          value={field}
          placeholder={value}
          onChange={(e) => set({ ...names, [value]: e.target.value })}
        />
      </div>
    );
  });
  return (
    <div className="sweep-options">
      <div className="row">
        <strong>Splunk columns</strong>
        <button onClick={() => patch({ columns: Object.values(fields) })}>
          Select all
        </button>
        <button onClick={() => patch({ columns: [] })}>Clear columns</button>
        <button disabled={!Object.keys(names).length} onClick={() => set({})}>
          Reset field names
        </button>
      </div>
      <div className="sweep-columns">{toggles.slice(0, 8)}</div>
      {toggles.length > 8 && (
        <details>
          <summary>More columns</summary>
          <div className="sweep-columns">{toggles.slice(8)}</div>
        </details>
      )}
      {c.columns.length > 0 && (
        <small>
          Edit selected field names to match your SIEM. Columns appear in
          selection order.
        </small>
      )}
    </div>
  );
}

function Query({ text, label }: { text: string; label: string }) {
  // Always render the full query. Use plain text for large batches to keep DOM size bounded.
  return (
    <pre className="wrap" tabIndex={0} aria-label={label}>
      {text.length > 20000
        ? text
        : text
            .split(
              /("(?:[^"\\]|\\.)*"|\b(?:OR|AND|index|earliest|latest|table)\b)/g,
            )
            .map((part, i) =>
              i % 2 ? (
                <span
                  key={i}
                  className={part.startsWith('"') ? "literal" : "accent"}
                >
                  {part}
                </span>
              ) : (
                part
              ),
            )}
    </pre>
  );
}

export function Sweep({
  c,
  patch,
  seed,
  reset,
}: Props & { seed: string; reset: () => void }) {
  const input = useRef<HTMLTextAreaElement>(null);
  const [ready, setReady] = useState(Boolean(seed.trim())),
    [mixed, setMixed] = useState(false),
    [rows, setRows] = useState<Row[]>([]),
    [filter, setFilter] = useState("All"),
    [indexes, setIndexes] = useState(["index=*"]),
    [fieldNames, setFieldNames] = useState<Record<string, string>>({}),
    [page, setPage] = useState(0),
    [time, setTime] = useState({
      ...initial,
      range: "Start until now",
      moving: true,
    }),
    [timed, setTimed] = useState(false),
    [groups, setGroups] = useState<Group[]>([]),
    [version, setVersion] = useState(0);
  const job = useJob();
  const extraction = useJob();
  function invalidate() {
    job.stop();
    setGroups([]);
  }
  useEffect(invalidate, [
    c.siem,
    c.count,
    c.table,
    c.columns,
    time,
    timed,
    indexes,
    fieldNames,
    rows,
    filter,
  ]);
  function pending() {
    extraction.stop();
    invalidate();
    if (rows.length) setRows([]);
    setPage(0);
    setFilter("All");
  }
  const { total, counts, extra, ambiguous, privateIps } = useMemo(() => {
    const counts = new Map<string, number>();
    const seen = new Set(rows.map((r) => r.value));
    let total = 0,
      ambiguous = 0,
      privateIps = 0;
    const hosts: Row[] = [];
    for (const x of rows) {
      total += x.origins.length;
      const label = indicatorCategory(x.type);
      counts.set(label, (counts.get(label) ?? 0) + 1);
      if (x.issue && x.type !== "Invalid") ambiguous++;
      if (x.scope === "Private") privateIps++;
      if (x.host && !x.off && (filter === "All" || filter === label)) {
        const host = classify(x.host);
        if (host.type !== "Invalid" && !seen.has(host.value))
          hosts.push({ ...host, origins: x.origins });
      }
    }
    return { total, counts, extra: merge(hosts), ambiguous, privateIps };
  }, [rows, filter]);
  const filtered =
    filter === "All"
      ? rows
      : rows.filter((x) => indicatorCategory(x.type) === filter);
  const chosen = filtered.filter((x) => x.type !== "Invalid" && !x.off);
  const effectiveTime = {
    ...time,
    moving:
      time.range === "Start until now" || Math.min(c.count, chosen.length) <= 1,
  };
  const hasDomains = chosen.some((x) => x.type === "Domain");
  const splunk = c.siem !== "Elastic";
  let indexError = "";
  let wildcard = false;
  if (splunk) {
    try {
      const values = indexes.map(splunkIndex);
      wildcard = values.length > 1 && values.includes("index=*");
    } catch (e) {
      indexError = (e as Error).message;
    }
  }
  const pageNo = Math.min(
    page,
    Math.max(0, Math.ceil(filtered.length / pageSize) - 1),
  );
  let problem = "";
  if (timed) {
    try {
      if (time.range === "Start until now" || time.range === "Custom") {
        if (!time.start) throw Error("Choose a start date and time.");
        if (time.range === "Custom" && !time.end)
          throw Error("Choose an end date and time or select Until now.");
      }
      bounds(effectiveTime);
    } catch (e) {
      problem = (e as Error).message;
    }
  }
  if (!problem && splunk && c.table && !c.columns.length)
    problem =
      "Choose at least one Splunk column or turn off the results table.";
  if (!problem && splunk && c.table) {
    try {
      table({ ...c, fieldNames });
    } catch (e) {
      problem = (e as Error).message;
    }
  }
  function generate() {
    invalidate();
    setVersion((v) => v + 1);
    job.run<Group[]>(
      {
        job: "render",
        rows: chosen,
        c: { ...c, indexes, fieldNames },
        t: timed ? bounds(effectiveTime) : null,
        platforms: c.siem === "Both" ? ["Splunk", "Elastic"] : [c.siem],
      },
      setGroups,
    );
  }
  return (
    <div className="sweep">
      <section>
        <div className="row">
          <h2>Indicators</h2>
          <Toggle
            label="Mixed logs"
            value={mixed}
            set={(x) => {
              pending();
              setMixed(x);
            }}
          />
        </div>
        <textarea
          ref={input}
          aria-label="Indicators"
          spellCheck={false}
          maxLength={2000000}
          placeholder={
            mixed
              ? "Paste logs or key/value pairs…"
              : "Paste one indicator per line (IP, Domain/URL, Email or Hash)…"
          }
          defaultValue={seed}
          onPaste={(e) => {
            const entry = e.currentTarget;
            const text = e.clipboardData
              .getData("text/plain")
              .replace(/\r\n?/g, "\n");
            if (
              text.length +
                entry.value.length -
                (entry.selectionEnd - entry.selectionStart) >
              2000000
            ) {
              e.preventDefault();
              return job.err("Input exceeds two million characters.");
            }
            if (text.length >= 50000) {
              e.preventDefault();
              entry.setRangeText(
                text,
                entry.selectionStart,
                entry.selectionEnd,
                "end",
              );
              pending();
              setReady(Boolean(entry.value.trim()));
            }
          }}
          onInput={(e) => {
            pending();
            setReady(Boolean(e.currentTarget.value.trim()));
          }}
        />
        <div className="row">
          <button
            className="primary"
            disabled={!ready || job.busy || extraction.busy}
            onClick={() =>
              extraction.run<Row[]>(
                { input: input.current?.value, mixed },
                (x) => {
                  if (!x.length) return extraction.err("No candidates found.");
                  setRows(x);
                  setPage(0);
                  setFilter("All");
                },
              )
            }
          >
            <ScanLine />
            Extract IOCs
          </button>
          <button onClick={reset}>Reset</button>
          {!!rows.length && (
            <small role="status">
              {total} occurrences · {rows.length} unique · {total - rows.length}{" "}
              duplicates
            </small>
          )}
        </div>
        {rows.length > 0 && (
          <>
            <div
              className="sweep-filter"
              role="group"
              aria-label="Filter by type"
            >
              <ListFilter aria-hidden />
              {[
                "All",
                ...[...counts.keys()].filter((k) => k !== "Invalid"),
              ].map((k) => (
                <button
                  key={k}
                  aria-label={k}
                  aria-pressed={filter === k}
                  onClick={() => {
                    setFilter(k);
                    setPage(0);
                  }}
                >
                  {k} <span>{k === "All" ? rows.length : counts.get(k)}</span>
                </button>
              ))}
            </div>
            <details className="sweep-review">
              <summary>
                Review indicators{" "}
                <small>
                  {" "}
                  · {counts.get("Invalid") ?? 0} invalid · {ambiguous} ambiguous
                  · {privateIps} private · {rows.length - chosen.length}{" "}
                  excluded
                </small>
              </summary>
              <div className="sweep-list">
                {filtered
                  .slice(pageNo * pageSize, (pageNo + 1) * pageSize)
                  .map((x) => (
                    <div className="sweep-candidate" key={x.value}>
                      <input
                        type="checkbox"
                        aria-label={"Select " + x.value}
                        checked={x.type !== "Invalid" && !x.off}
                        disabled={x.type === "Invalid"}
                        onChange={() =>
                          setRows(
                            rows.map((y) =>
                              x === y ? { ...x, off: !x.off } : y,
                            ),
                          )
                        }
                      />
                      <details>
                        <summary>{x.value}</summary>
                        <pre className="wrap">
                          {x.origins
                            .map((y) => "L" + y.line + " " + y.original)
                            .join("\n")}
                        </pre>
                      </details>
                      <small>
                        {indicatorCategory(x.type)} ×{x.origins.length}{" "}
                        {x.scope} {x.issue}{" "}
                        {(x.off || x.type === "Invalid") && " · Excluded"}
                      </small>
                    </div>
                  ))}
              </div>
              <div className="row">
                {filtered.length > pageSize && (
                  <>
                    <button
                      disabled={!pageNo}
                      onClick={() => setPage(pageNo - 1)}
                    >
                      Previous
                    </button>
                    <small>
                      Page {pageNo + 1} of{" "}
                      {Math.ceil(filtered.length / pageSize)}
                    </small>
                    <button
                      disabled={(pageNo + 1) * pageSize >= filtered.length}
                      onClick={() => setPage(pageNo + 1)}
                    >
                      Next
                    </button>
                  </>
                )}
                <Clip
                  data={chosen.map((x) => x.value).join("\n")}
                  label="Copy selected"
                />
              </div>
              {extra.length > 0 && (
                <details>
                  <summary>
                    Additional hosts from URLs and emails ({extra.length})
                  </summary>
                  <pre className="wrap">
                    {extra.map((x) => x.value).join("\n")}
                  </pre>
                  <button
                    onClick={() => {
                      setRows([...rows, ...extra]);
                      setFilter("All");
                      setPage(0);
                    }}
                  >
                    Include hosts
                  </button>
                </details>
              )}
            </details>
            <div className="sweep-count">
              <strong>{chosen.length} selected</strong>
              <small>
                {filter === "All"
                  ? "Only selected indicators go into the queries."
                  : "Only " + filter + " indicators go into the queries."}
              </small>
            </div>
          </>
        )}
      </section>
      <section>
        <div className="row sweep-platform">
          <Select
            label="SIEM"
            list={["Both", "Splunk", "Elastic"]}
            value={c.siem}
            set={(siem) => patch({ siem })}
          />
          {splunk && <Indexes indexes={indexes} set={setIndexes} />}
          <label>
            Split into
            <select
              aria-label="Split into"
              value={c.count}
              onChange={(e) => patch({ count: Number(e.target.value) })}
            >
              {splitCounts.map((n) => (
                <option key={n} value={n}>
                  {n === 1 ? "1 query" : n + " queries"}
                </option>
              ))}
            </select>
          </label>
        </div>
        {indexError && (
          <p role="alert" id="sweep-index-error">
            {indexError}
          </p>
        )}
        {wildcard && (
          <small>
            Indexes use OR. Replace index=* to limit your search to specific
            indexes.
          </small>
        )}
        <div className="sweep-toggles">
          <div>
            <Clock3 aria-hidden />
            <Toggle label="Add time range" value={timed} set={setTimed} />
          </div>
          {splunk && (
            <div>
              <Table2 aria-hidden />
              <Toggle
                label="Include results table"
                value={c.table}
                set={(table) => patch({ table })}
              />
            </div>
          )}
        </div>
        {timed && <TimeRange t={effectiveTime} set={setTime} />}
        {splunk && c.table && (
          <Columns c={c} patch={patch} names={fieldNames} set={setFieldNames} />
        )}
        {problem && <p role="alert">{problem}</p>}
        <div className="row">
          <button
            className="primary"
            disabled={
              !chosen.length ||
              !!problem ||
              !!indexError ||
              job.busy ||
              extraction.busy
            }
            onClick={generate}
          >
            <Play />
            {groups.length ? "Regenerate" : "Generate queries"}
          </button>
          {!timed && <small>Set the time in your SIEM.</small>}
        </div>
      </section>
      {(job.busy || extraction.busy) && <p role="status">Processing…</p>}
      {extraction.error && <p role="alert">{extraction.error}</p>}
      {job.error && <p role="alert">{job.error}</p>}
      {groups.map(({ p, queries, error }) => (
        <section key={p + version}>
          <div className="row">
            <h2>{p === "Elastic" ? "Elastic KQL" : "Splunk SPL"}</h2>
            {queries.length > 1 && (
              <Clip
                label="Copy All"
                data={queries.map((x) => x.text).join("\n\n\n")}
              />
            )}
          </div>
          {error && (
            <p role="alert">
              {p} query unavailable. {error}
            </p>
          )}
          {!error && p === "Elastic" && hasDomains && (
            <p>
              *domain* requires leading wildcards in Kibana and can also match
              partial names.
            </p>
          )}
          {!error && p === "Elastic" && timed && (
            <p>The Kibana time picker can narrow results further.</p>
          )}
          {!error &&
            p === "Splunk" &&
            timed &&
            (!effectiveTime.moving ||
              effectiveTime.range === "Start until now") && (
              <p>
                Dates use MM/DD/YYYY and your device’s clock ({time.zone}).
                Check that Splunk uses the same time zone.
              </p>
            )}
          {queries.map(({ count, text }, i) => (
            <article key={i}>
              <div className="row">
                <strong>
                  {queries.length > 1 ? "Batch " + (i + 1) + " · " : ""}
                  {count} {count === 1 ? "IOC" : "IOCs"} · {text.length}{" "}
                  characters
                </strong>
                <Clip data={text} keep />
              </div>
              {text.length > 10000 && (
                <p role="alert">Long query. Environment limits vary.</p>
              )}
              <Query text={text} label={p + " query " + (i + 1)} />
            </article>
          ))}
        </section>
      ))}
    </div>
  );
}
