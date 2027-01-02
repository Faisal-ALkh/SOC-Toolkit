import { parse } from "./parse";
import { assign } from "./mapping";
import { relationships } from "./nat";
import { verify } from "./validate";
import { context } from "./context";
import {
  emptyMemory,
  type Data,
  type Memory,
  type Report,
  type Span,
  type Row,
} from "./types";

export function mask(
  data: Data,
  memory: Memory = emptyMemory(),
  nested = false,
): Report {
  const warnings = new Set<string>(),
    blocked = new Set<string>(),
    plain = new Set<string>();
  const { text, changes, config } = data;
  const { hits, json, numeric, evidence } = parse(
    data,
    plain,
    warnings,
    blocked,
  );
  const { rows, record, reverse } = assign(
    text,
    hits,
    changes,
    memory,
    blocked,
    nested,
    config.rules,
  );
  const locations = new Map(hits.map((h, i) => [h.start, record[i]]));
  const byId = new Map(rows.map((r) => [r.id, r]));
  const rel = relationships(evidence, hits);
  for (const msg of rel.warnings) warnings.add(msg);
  const edges = new Map<string, Set<string>>();
  function link(a?: Row, b?: Row) {
    if (!a || !b || a.id === b.id || a.secret || b.secret) return;
    for (const [x, y] of [
      [a, b],
      [b, a],
    ]) {
      const set = edges.get(x.id) ?? new Set<string>();
      set.add(y.id);
      edges.set(x.id, set);
    }
  }
  for (const [a, b] of rel.links) link(locations.get(a), locations.get(b));
  const pairs = new Map<string, Row>();
  for (const [i, h] of hits.entries())
    if (h.relation) {
      const first = pairs.get(h.relation);
      if (first) link(first, record[i]);
      else pairs.set(h.relation, record[i]);
    }
  const sequence = new Map<string, number>();
  const nat = rel.nat.map((n) => {
    const from = locations.get(n.original),
      to = locations.get(n.translated);
    link(from, to);
    const key = JSON.stringify([
      from?.id,
      to?.id,
      n.port,
      n.newPort,
      n.protocol,
      n.connection,
      n.time,
      n.type,
      locations.get(n.firewall ?? -1)?.id,
    ]);
    const occurrence = sequence.get(key) ?? 0;
    sequence.set(key, occurrence + 1);
    const index = key + occurrence;
    if (!memory.nat.has(index))
      memory.nat.set(
        index,
        "NAT" + String(memory.nat.size + 1).padStart(3, "0"),
      );
    return { ...n, id: memory.nat.get(index)! };
  });
  for (const row of rows)
    for (const other of changes.edits.get(row.id)?.link ?? [])
      link(row, byId.get(other));
  for (const row of rows) row.related = [...(edges.get(row.id) ?? [])];
  let prev = 0,
    out = "";
  const spans: Span[] = [];
  for (const [i, h] of hits.entries()) {
    const row = record[i];
    const kept =
      !h.secret &&
      (changes.once.get(h.start) ??
        changes.edits.get(row.id)?.keep ??
        !!h.protected);
    if (kept) row.kept++;
    const quote = !kept && numeric.get(h.start) === h.end;
    const value = kept ? text.slice(h.start, h.end) : row.name;
    out += text.slice(prev, h.start);
    const outStart = out.length;
    out += quote ? JSON.stringify(value) : value;
    spans.push({
      start: h.start,
      end: h.end,
      outStart,
      outEnd: out.length,
      id: row.id,
      kept,
    });
    prev = h.end;
  }
  out += text.slice(prev);
  verify(text, out, config, rows, spans, nat, json, warnings, blocked);
  const decoded: string[] = [];
  if (!nested)
    for (const inner of plain) {
      const result = mask(
        {
          text: inner,
          config,
          changes: { edits: changes.edits, manual: [], once: new Map() },
        },
        memory,
        true,
      );
      decoded.push(
        result.blocked.length
          ? "Decoded content withheld. Review the original locally."
          : result.text,
      );
    }
  return {
    text: out,
    rows,
    nat,
    spans,
    context: blocked.size ? "" : context(rows, nat, locations),
    decoded,
    reverse,
    memory,
    warnings: [...warnings],
    blocked: [...blocked],
  };
}
