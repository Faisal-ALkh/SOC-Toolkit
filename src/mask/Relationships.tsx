import { useState, useMemo, useRef } from "react";
import {
  ListTree,
  ArrowUpDown,
  ChevronLeft,
  ChevronRight,
  Filter,
} from "lucide-react";
import { locationsByStart } from "./context";
import { revise } from "./mapping";
import type { Row, Changes, Data } from "./types";
import type { Result } from "./session";
import type { Focus } from "./Editors";
import { EditMask, type Selection } from "./Dialogs";
const types: Record<string, (r: Row) => boolean> = {
  All: () => true,
  Clients: (r) => r.kind === "CLIENT",
  Hosts: (r) => r.kind === "HOST",
  "IP Addresses": (r) => !!r.ip,
  Networks: (r) => !!r.ip?.net,
  Users: (r) => ["USER", "SERVICE_ACCOUNT", "PERSON", "GROUP"].includes(r.kind),
  Domains: (r) => r.kind === "DOMAIN",
  SIDs: (r) => r.kind.endsWith("SID"),
  Credentials: (r) => !!r.secret,
  Other: (r) =>
    ![
      "HOST",
      "DOMAIN",
      "CLIENT",
      "USER",
      "SERVICE_ACCOUNT",
      "GROUP",
      "PERSON",
      "IP",
    ].includes(r.kind) &&
    !r.kind.endsWith("SID") &&
    !r.secret,
  "Needs Review": (r) => !!(r.suggestion || r.review),
  "Kept Original": (r) => !!r.kept,
};
const fields = [
  "Original value",
  "Masked value",
  "Entity type",
  "Classification",
  "Occurrences",
  "Related entities",
  "Status",
];
const status = (r: Row) =>
  r.secret
    ? "Removed"
    : r.kept
      ? r.kept === r.spans.length
        ? "Kept original"
        : "Partly kept"
      : r.group !== r.id
        ? "Merged"
        : r.review || r.suggestion
          ? "Review"
          : "Masked";
const original = (r: Row) => (r.secret ? "Removed" : r.originals.join(" · "));
const pageSize = 30;
const collator = new Intl.Collator(undefined, { numeric: true });
export function Relationships({
  report,
  data,
  apply,
  focus,
  select,
  manual,
  cancel,
}: {
  report?: Result;
  data: Data;
  apply: (changes: Changes) => void;
  focus: Focus;
  select: (f: Focus) => void;
  manual?: Selection;
  cancel: () => void;
}) {
  const [filter, filterBy] = useState("All"),
    [query, search] = useState(""),
    [page, go] = useState(0);
  const [sort, order] = useState([-1, 1]);
  const [picks, choose] = useState<string[]>([]);
  const [detail, show] = useState<string>();
  const [edit, setEdit] = useState<string>();
  const panel = useRef<HTMLDetailsElement>(null);
  const [expanded, expand] = useState(false);
  const index = useMemo(
    () => new Map(report?.rows.map((r) => [r.id, r])),
    [report],
  );
  const starts = useMemo(
    () =>
      report
        ? locationsByStart(report.rows, report.spans)
        : new Map<number, Row>(),
    [report],
  );
  const counts = useMemo(() => {
    const c: Record<string, number> = {};
    for (const [key, test] of Object.entries(types)) {
      const rows = report?.rows.filter(test) ?? [];
      c[key] =
        key === "Networks"
          ? new Set(rows.map((r) => r.ip?.net)).size
          : key === "Credentials"
            ? rows.reduce((n, r) => n + r.spans.length, 0)
            : new Set(rows.map((r) => r.group)).size;
    }
    return c;
  }, [report]);
  if (!report) return null;
  const { rows, nat, spans } = report;
  const selected = picks.filter((id) => index.has(id));
  const related = (r: Row) => r.related.map((id) => index.get(id)!.name);
  const item = detail ? index.get(detail) : undefined;
  const text = (r: Row) => [
    original(r),
    r.name,
    r.kind,
    r.classification,
    r.spans.length,
    related(r).join(" "),
    status(r),
  ];
  const needle = query.trim().toLowerCase();
  const filtered =
    filter === "NAT"
      ? []
      : rows.filter(
          (r) =>
            types[filter](r) &&
            (!needle || text(r).join(" ").toLowerCase().includes(needle)),
        );
  const [col, dir] = sort;
  if (col >= 0) {
    const values = new Map(filtered.map((r) => [r.id, String(text(r)[col])]));
    filtered.sort(
      (a, b) => collator.compare(values.get(a.id)!, values.get(b.id)!) * dir,
    );
  }
  const nats = nat.filter(
    (n) =>
      !needle ||
      [
        n.id,
        n.type,
        n.time,
        n.connection,
        n.protocol,
        ...[n.original, n.translated, n.firewall].flatMap((i) =>
          i === undefined
            ? []
            : [starts.get(i)?.name, starts.get(i)?.originals.join(" ")],
        ),
      ]
        .join(" ")
        .toLowerCase()
        .includes(needle),
  );
  const length = filter === "NAT" ? nats.length : filtered.length;
  const last = Math.max(0, Math.ceil(length / pageSize) - 1),
    current = Math.min(page, last),
    begin = current * pageSize;
  const visible = filtered.slice(begin, begin + pageSize);
  const checkable = visible.filter((r) => !r.secret).map((r) => r.id);
  function category(key: string, scroll = false) {
    filterBy(key);
    go(0);
    search("");
    show(undefined);
    choose([]);
    if (panel.current) {
      expand(true);
      if (scroll)
        requestAnimationFrame(() =>
          panel.current?.scrollIntoView({ block: "start" }),
        );
    }
  }
  function visit(r: Row) {
    select({ id: r.id, index: r.spans[0] });
    show(r.id);
  }
  function keep(ids: string[], yes: boolean) {
    const next = revise(data.changes, ids, { keep: yes });
    next.once = new Map(data.changes.once);
    for (const id of ids)
      index.get(id)?.spans.forEach((i) => next.once.delete(spans[i].start));
    apply(next);
    choose([]);
  }
  function group(merge: boolean) {
    const first = index.get(selected[0])!.group;
    const next = { ...data.changes, edits: new Map(data.changes.edits) };
    for (const id of selected) {
      const prev = next.edits.get(id) ?? {};
      next.edits.set(
        id,
        merge
          ? { ...prev, merge: id === first ? undefined : first }
          : {
              ...prev,
              link: [
                ...new Set([
                  ...(prev.link ?? []),
                  ...selected.filter((s) => s !== id),
                ]),
              ],
            },
      );
    }
    apply(next);
    choose([]);
  }
  const ids = new Set(selected.map((id) => index.get(id)?.kind));
  const canMerge = selected.length > 1 && ids.size === 1 && !ids.has("IP");
  const natRows = (list: typeof nat) => (
    <div className="mxScroll">
      <table className="mxNat">
        <thead>
          <tr>
            {[
              "NAT ID",
              "Original IP",
              "Masked original IP",
              "Port",
              "Translated IP",
              "Masked translated IP",
              "New port",
              "Type",
              "Connection ID",
              "Timestamp",
              "Firewall",
            ].map((k) => (
              <th key={k}>{k}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {list.map((n) => {
            const a = starts.get(n.original)!,
              b = starts.get(n.translated)!;
            return (
              <tr key={n.id}>
                <td>{n.id}</td>
                <td>
                  <button onClick={() => visit(a)}>{a.originals[0]}</button>
                </td>
                <td>{a.name}</td>
                <td>{n.port || "—"}</td>
                <td>
                  <button onClick={() => visit(b)}>{b.originals[0]}</button>
                </td>
                <td>{b.name}</td>
                <td>{n.newPort || "—"}</td>
                <td>
                  {n.type} {n.protocol}
                </td>
                <td>{n.connection || "—"}</td>
                <td>
                  {n.time || "—"}
                  {n.teardown && <p>Closed · {n.teardown}</p>}
                </td>
                <td>{starts.get(n.firewall ?? -1)?.name ?? "—"}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
  const associations = item
    ? nat.filter((n) =>
        [n.original, n.translated, n.firewall].some(
          (i) => i !== undefined && starts.get(i)?.id === item.id,
        ),
      )
    : [];
  const span = item
    ? spans[
        focus.id === item.id &&
        focus.index !== undefined &&
        item.spans.includes(focus.index)
          ? focus.index
          : item.spans[0]
      ]
    : undefined;
  return (
    <>
      {data.text && (
        <div className="mxSummary">
          {[
            "Hosts",
            "IP Addresses",
            "Networks",
            "Users",
            "NAT",
            "Credentials",
            "Needs Review",
            "Kept Original",
          ].map((k) => {
            const total = k === "NAT" ? nat.length : counts[k];
            return total ? (
              <button
                className={k === "Needs Review" ? "mxWarn" : ""}
                key={k}
                onClick={() => category(k, true)}
              >
                <b>{total}</b>
                {total === 1
                  ? ((
                      {
                        Hosts: "Host",
                        "IP Addresses": "IP Address",
                        Networks: "Confirmed subnet",
                        Users: "User",
                        Credentials: "Credential removed",
                      } as Record<string, string>
                    )[k] ?? k)
                  : k === "Credentials"
                    ? "Credentials removed"
                    : k === "Networks"
                      ? "Confirmed subnets"
                      : k}
              </button>
            ) : null;
          })}
          {!counts.All && (
            <small>
              No automatic matches. Select text to mask it manually.
            </small>
          )}
        </div>
      )}
      {report.blocked.map((w) => (
        <p key={w} role="alert">
          {w}
        </p>
      ))}
      {report.warnings.length > 0 && (
        <details className="mxWarnings">
          <summary>
            {report.warnings.length} validation{" "}
            {report.warnings.length === 1 ? "note" : "notes"}
          </summary>
          {report.warnings.map((w) => (
            <p key={w}>{w}</p>
          ))}
        </details>
      )}
      <details
        className="mxPanel"
        ref={panel}
        open={expanded}
        onToggle={(e) => expand(e.currentTarget.open)}
      >
        <summary>
          <ListTree /> Mapping &amp; Relationships{" "}
          <small>
            {counts.All} unique · {spans.length} occurrences
          </small>
        </summary>
        <div className="mxBar mxFilters">
          <Filter />
          <select
            aria-label="Mapping category"
            value={filter}
            onChange={(e) => category(e.target.value)}
          >
            {[
              "All",
              "Clients",
              "Hosts",
              "IP Addresses",
              "Networks",
              "NAT",
              "Users",
              "Domains",
              "SIDs",
              "Credentials",
              "Other",
              "Needs Review",
              "Kept Original",
            ].map((k) => (
              <option key={k}>{k}</option>
            ))}
          </select>
          <input
            type="search"
            value={query}
            aria-label="Search mappings"
            placeholder="Search mappings"
            onChange={(e) => {
              search(e.target.value);
              go(0);
            }}
          />
          {nat.length > 0 && (
            <button onClick={() => category("NAT")}>
              NAT Relationships · {nat.length}
            </button>
          )}
          <small>{length} results</small>
        </div>
        {selected.length > 0 && (
          <div className="mxBar">
            <small>{selected.length} selected</small>
            <button onClick={() => keep(selected, true)}>Keep Original</button>
            <button onClick={() => keep(selected, false)}>
              Reapply Masking
            </button>
            {canMerge && (
              <button
                title="Use the first selected label for all selected identities"
                onClick={() => group(true)}
              >
                Merge identities
              </button>
            )}
            {selected.length === 2 && (
              <button onClick={() => group(false)}>Confirm relationship</button>
            )}
            <button onClick={() => choose([])}>Deselect</button>
          </div>
        )}
        {item && span && (
          <div className="mxInspect">
            <div className="mxBar">
              <strong>{item.name}</strong>
              <small>
                {item.spans.indexOf(spans.indexOf(span)) + 1} /{" "}
                {item.spans.length}
              </small>
              <button onClick={() => show(undefined)}>Close details</button>
            </div>
            {item.review && <p>{item.review}</p>}
            {item.related.length > 0 && (
              <div className="mxBar">
                Related{" "}
                {item.related.map((id) => (
                  <button key={id} onClick={() => visit(index.get(id)!)}>
                    {index.get(id)?.name}
                  </button>
                ))}
              </div>
            )}
            {!item.secret && (
              <div className="mxBar">
                <button
                  onClick={() => {
                    const once = new Map(data.changes.once);
                    once.set(span.start, !span.kept);
                    apply({ ...data.changes, once });
                  }}
                >
                  {span.kept ? "Mask this occurrence" : "Keep this occurrence"}
                </button>
                {item.group !== item.id && (
                  <button
                    onClick={() =>
                      apply(
                        revise(data.changes, [item.id], { merge: undefined }),
                      )
                    }
                  >
                    Separate identities
                  </button>
                )}
                {item.spans.length > 1 && (
                  <button onClick={() => setEdit("split")}>
                    Separate occurrence
                  </button>
                )}
                {data.changes.edits.get(item.id)?.link?.length ? (
                  <button
                    onClick={() => {
                      const edits = new Map(data.changes.edits);
                      for (const [id, e] of edits)
                        if (e.link)
                          edits.set(id, {
                            ...e,
                            link:
                              id === item.id
                                ? []
                                : e.link.filter((n) => n !== item.id),
                          });
                      apply({ ...data.changes, edits });
                    }}
                  >
                    Remove manual relationships
                  </button>
                ) : null}
              </div>
            )}
            {!!associations.length && filter !== "NAT" && (
              <details>
                <summary>Related translations · {associations.length}</summary>
                {natRows(associations)}
              </details>
            )}
          </div>
        )}
        {length === 0 ? (
          <p>No matching entries.</p>
        ) : filter === "NAT" ? (
          natRows(nats.slice(begin, begin + pageSize))
        ) : (
          <div className="mxScroll">
            <table>
              <thead>
                <tr>
                  <th>
                    <input
                      aria-label="Select page"
                      type="checkbox"
                      disabled={!checkable.length}
                      checked={
                        !!checkable.length &&
                        checkable.every((id) => selected.includes(id))
                      }
                      onChange={(e) =>
                        choose(
                          e.target.checked
                            ? [...new Set([...selected, ...checkable])]
                            : selected.filter((id) => !checkable.includes(id)),
                        )
                      }
                    />
                  </th>
                  {fields.map((f, i) => (
                    <th key={f}>
                      <button onClick={() => order([i, i === col ? -dir : 1])}>
                        {f}
                        <ArrowUpDown />
                      </button>
                    </th>
                  ))}
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {visible.map((r) => (
                  <tr
                    key={r.id}
                    className={focus.id === r.id ? "mxCurrent" : ""}
                  >
                    <td>
                      {!r.secret && (
                        <input
                          type="checkbox"
                          aria-label={"Select " + r.name}
                          checked={selected.includes(r.id)}
                          onChange={(e) =>
                            choose(
                              e.target.checked
                                ? [...selected, r.id]
                                : selected.filter((id) => id !== r.id),
                            )
                          }
                        />
                      )}
                    </td>
                    <td>
                      <button onClick={() => visit(r)}>{original(r)}</button>
                    </td>
                    <td>
                      {r.kept === r.spans.length ? (
                        <small>Kept original</small>
                      ) : (
                        r.name
                      )}
                    </td>
                    <td>{r.kind}</td>
                    <td>
                      {r.classification}
                      {r.suggestion && (
                        <button
                          onClick={() =>
                            apply(
                              revise(data.changes, [r.group], {
                                role: r.suggestion,
                              }),
                            )
                          }
                        >
                          Confirm {r.suggestion}
                        </button>
                      )}
                      {r.review && <small>{r.review}</small>}
                    </td>
                    <td>{r.spans.length}</td>
                    <td>
                      {related(r).slice(0, 2).join(", ")}
                      {r.related.length > 2
                        ? " +" + (r.related.length - 2)
                        : ""}
                    </td>
                    <td>{status(r)}</td>
                    <td>
                      <button
                        onClick={() => {
                          visit(r);
                          document
                            .querySelector(".mxEditors")
                            ?.scrollIntoView({ block: "start" });
                        }}
                      >
                        Show occurrences
                      </button>
                      {!r.secret && (
                        <>
                          <button onClick={() => setEdit(r.id)}>Edit</button>
                          <button onClick={() => keep([r.id], !r.kept)}>
                            {r.kept ? "Reapply Masking" : "Keep Original"}
                          </button>
                        </>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {last > 0 && (
          <div className="mxBar">
            <button disabled={!current} onClick={() => go(current - 1)}>
              <ChevronLeft />
              Previous page
            </button>
            {current + 1} / {last + 1}
            <button disabled={current === last} onClick={() => go(current + 1)}>
              Next page
              <ChevronRight />
            </button>
          </div>
        )}
      </details>
      {(manual || (edit && index.has(edit)) || (edit === "split" && span)) && (
        <EditMask
          row={edit ? index.get(edit) : undefined}
          selection={
            manual ??
            (edit === "split" && span
              ? { start: span.start, end: span.end, separate: true }
              : undefined)
          }
          report={report}
          data={data}
          apply={apply}
          close={() => {
            setEdit(undefined);
            cancel();
          }}
        />
      )}
    </>
  );
}
