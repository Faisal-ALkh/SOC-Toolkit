import { redaction } from "./secrets";
import { validLabel } from "./parse";
import type { Changes, Edit, Entry, Hit, Memory, Row } from "./types";
const pad = (n: number) => String(n).padStart(3, "0");

function number(memory: Memory, series: string) {
  const n = (memory.numbers.get(series) ?? 0) + 1;
  memory.numbers.set(series, n);
  return pad(n);
}

// Unambiguous tuple keys are internal. Display counters survive edits and
// clearing a document. Only starting a new investigation clears the registry.
function register(h: Hit, text: string, memory: Memory, reserved: Set<string>) {
  const raw = h.secret ? "" : text.slice(h.start, h.end);
  const key = JSON.stringify([h.kind, h.identity ?? raw.toLowerCase()]);
  let item = memory.ids.get(key);
  if (!item) {
    let base = h.secret
      ? redaction(h.kind)
      : h.kind + "_" + number(memory, h.kind);
    while (
      !h.secret &&
      (reserved.has(base) || reserved.has("CLIENT_001_" + base))
    )
      base = h.kind + "_" + number(memory, h.kind);
    item = { id: crypto.randomUUID(), base, kind: h.kind, originals: [] };
    memory.ids.set(key, item);
  }
  if (!h.secret && !item.originals.includes(raw)) item.originals.push(raw);
  item.ip = h.ip;
  if (h.manual && !h.fromRule) item.manual = h.manual;
  item.client = h.client;
  return item;
}
function display(entry: Entry, edit: Edit, memory: Memory) {
  const { base, client } = entry;
  const kind = edit.kind || entry.kind;
  const ip = entry.ip ? { ...entry.ip, ...edit.ip } : undefined;
  const prefix =
    client && ["HOST", "DOMAIN"].includes(kind) ? "CLIENT_001_" : "";
  let name = base;
  if (ip)
    name = [
      ip.owner,
      ip.side,
      ip.range,
      ip.family,
      ip.net || "NETUNKNOWN",
      base.replace("_", ""),
    ]
      .filter(Boolean)
      .join("_");
  else if (kind !== entry.kind || edit.role) {
    const role = edit.role || kind;
    const key = JSON.stringify([entry.id, role]);
    if (!memory.numbers.has(key))
      memory.numbers.set(key, Number(number(memory, role)));
    name = role + "_" + pad(memory.numbers.get(key)!);
  }
  return { kind, ip, name: edit.label || prefix + name };
}
export function assign(
  text: string,
  hits: Hit[],
  changes: Changes,
  memory: Memory,
  blocked: Set<string>,
  localOnly = false,
  rules: string[] = [],
) {
  const reserved = new Set(
    hits
      .filter((h) => h.kind === "IDENTIFIER")
      .map((h) => text.slice(h.start, h.end)),
  );
  const entries = hits.map((h) => register(h, text, memory, reserved));
  const records = localOnly ? new Set(entries) : memory.ids.values();
  const byId = new Map([...records].map((e) => [e.id, e]));
  const rows = new Map<string, Row>(),
    reverse = new Map<string, string[]>();
  const edits = changes.edits;
  const labels = new Map<string, string>();
  const ambiguous = new Set<string>();
  const configured = new Map<string, string>();
  // A rule remains available for restoration across pastes, but undoing or
  // removing it must release its label, including after a collision.
  for (const rule of rules) {
    const [term, label] = rule.split(/\s*=>\s*/);
    if (!term || !label || !validLabel(label)) continue;
    const previous = memory.ids.get(
      JSON.stringify(["CUSTOM", term.toLowerCase()]),
    );
    if (previous) configured.set(previous.id, label);
  }
  for (const [i, h] of hits.entries()) {
    if (h.manual) configured.set(entries[i].id, h.manual);
  }
  for (const item of byId.values()) {
    if (!item.originals.length) continue;
    let target = item;
    const seen = new Set<string>();
    while (edits.get(target.id)?.merge) {
      if (seen.has(target.id)) {
        blocked.add("Separate cyclic identity merges before copying.");
        break;
      }
      seen.add(target.id);
      const next = byId.get(edits.get(target.id)!.merge!);
      if (!next) break;
      target = next;
    }
    const edit = edits.get(target.id) ?? {};
    const { name, kind, ip } = display(target, edit, memory);
    const label =
      edit.label || configured.get(target.id) || target.manual || name;
    const folded = label.toLowerCase();
    const prev = labels.get(folded);
    if (
      !validLabel(label) ||
      (prev && prev !== target.id) ||
      reserved.has(label)
    ) {
      ambiguous.add(folded);
      blocked.add(
        "Duplicate or invalid replacement. Change the label or merge the identities.",
      );
    }
    labels.set(folded, target.id);
    const values = reverse.get(label) ?? [];
    for (const v of item.originals) if (!values.includes(v)) values.push(v);
    reverse.set(label, values);
    rows.set(item.id, {
      id: item.id,
      group: target.id,
      originals: item.originals,
      name: label,
      kind,
      sourceKind: item.kind,
      ip,
      classification: ip
        ? [ip.owner, ip.side, ip.range, ip.family, ip.net || "NETUNKNOWN"]
            .filter(Boolean)
            .join(" · ")
        : edit.role || (item.client ? "Client" : "Detected"),
      kept: 0,
      spans: [],
      related: [],
    });
  }
  const active = new Map<string, Row>();
  const record = hits.map((hit, i) => {
    const entry = entries[i];
    let row = rows.get(entry.id);
    if (!row) {
      row = {
        id: entry.id,
        group: entry.id,
        originals: [],
        name: entry.base,
        kind: hit.kind,
        sourceKind: hit.kind,
        classification: "Removed",
        secret: true,
        kept: 0,
        spans: [],
        related: [],
      };
      rows.set(entry.id, row);
    }
    if (hit.protected) row.protected = true;
    if (!edits.get(row.group)?.role) {
      row.suggestion ||= hit.suggestion;
      row.review ||= hit.review;
    }
    if (row.ip && !row.ip.net)
      row.review = "Subnet unconfirmed. Assign one if known.";
    if (row.ip && !row.ip.side)
      row.review = "Network relationship unconfirmed.";
    row.spans.push(i);
    active.set(row.id, row);
    return row;
  });
  for (const key of reverse.keys())
    if (ambiguous.has(key.toLowerCase())) reverse.delete(key);
  return { rows: [...active.values()], record, reverse };
}

export function revise(changes: Changes, ids: string[], patch: Edit) {
  const edits = new Map(changes.edits);
  for (const id of ids) edits.set(id, { ...edits.get(id), ...patch });
  return { ...changes, edits };
}

// Position-based exceptions must never migrate to a different value after
// a paste. Retain only selections inside the unchanged prefix or suffix.
export function rebase(changes: Changes, old: string, text: string): Changes {
  if (!changes.once.size && !changes.manual.length) return changes;
  let a = 0,
    b = 0;
  while (a < Math.min(old.length, text.length) && old[a] === text[a]) a++;
  while (
    b < Math.min(old.length, text.length) - a &&
    old.at(-b - 1) === text.at(-b - 1)
  )
    b++;
  const delta = text.length - old.length;
  const manual = changes.manual.flatMap((h) =>
    h.end <= a
      ? [h]
      : h.start >= old.length - b
        ? [{ ...h, start: h.start + delta, end: h.end + delta }]
        : [],
  );
  // A retained occurrence is specific to its source document.
  return { edits: changes.edits, manual, once: new Map() };
}
