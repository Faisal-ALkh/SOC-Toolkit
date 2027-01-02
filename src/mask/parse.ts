import { detect } from "./detect";
import { network } from "./network";
import { secrets } from "./secrets";
import type { Data, Hit } from "./types";

export const validLabel = (s: string) =>
  /^[\p{L}][\p{L}\p{M}\d_-]{0,95}$/u.test(s) && !/^REDACTED_/i.test(s);
export const escape = (s: string) =>
  s.replace(/[.*+?^$\x7b\x7d()|[\]\\]/g, "\\$&");

// Locate JSON keys and numbers without reformatting the document. A numeric
// tenant identifier must become a quoted JSON string after masking.
export function structure(text: string) {
  const keys = new Set<number>(),
    numeric = new Map<number, number>();
  let json = false;
  if (/^\s*[\[{]/.test(text)) {
    try {
      JSON.parse(text);
      json = true;
    } catch {
      /* JSONL and mixed exports are still scanned */
    }
    for (const m of text.matchAll(
      /"(?:[^"\\\r\n]|\\.)*"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g,
    )) {
      const end = m.index + m[0].length;
      if (m[0][0] !== '"') numeric.set(m.index, end);
      else if (/^\s*:/.test(text.slice(end, end + 128)))
        for (let i = m.index; i < end; i++) keys.add(i);
    }
  }
  return { keys, numeric, json };
}

export function parse(
  data: Data,
  decoded: Set<string>,
  warnings: Set<string>,
  blocked: Set<string>,
) {
  const { text, config, changes } = data;
  const { keys, numeric, json } = structure(text);
  const candidates: Hit[] = [...changes.manual];
  for (const rule of config.rules) {
    const [term, label, extra] = rule.split(/\s*=>\s*/);
    if (!term || !label || !validLabel(label) || extra !== undefined) {
      blocked.add("Use original => LABEL for each custom rule.");
      continue;
    }
    for (const m of text.matchAll(new RegExp(escape(term), "giu")))
      candidates.push({
        start: m.index,
        end: m.index + m[0].length,
        kind: "CUSTOM",
        manual: label,
        fromRule: true,
        priority: 94,
      });
  }
  // Occupancy makes selection linear after sorting, including dense logs.
  // Union overlapping secret detectors first so no suffix can be exposed.
  const sensitive = secrets(text, decoded).sort(
    (a, b) => a.start - b.start || b.end - a.end,
  );
  const hits: Hit[] = [];
  for (const hit of sensitive) {
    const prev = hits.at(-1);
    if (prev && hit.start < prev.end) {
      prev.end = Math.max(prev.end, hit.end);
      continue;
    }
    hits.push(hit);
  }
  // Redact before all relationship and identity analysis, including metadata
  // like timestamps. UTF-16 offsets must continue to refer to the original.
  const parts: string[] = [];
  let cursor = 0;
  for (const h of hits) {
    const filler =
      numeric.get(h.start) === h.end
        ? "1".repeat(h.end - h.start)
        : text.slice(h.start, h.end).replace(/[^\r\n]/g, "*");
    parts.push(text.slice(cursor, h.start), filler);
    cursor = h.end;
  }
  const evidence = cursor ? parts.join("") + text.slice(cursor) : text;
  for (const match of detect(evidence, config)) candidates.push(match);
  for (const address of network(evidence, config)) candidates.push(address);
  const busy = new Uint8Array(text.length);
  for (const h of hits) busy.fill(1, h.start, h.end);
  for (const n of keys) busy[n] = 1;
  // Prevent a second pass over generated placeholders, or a new identifier
  // accidentally resolving an existing literal in a pasted log.
  for (const m of text.matchAll(
    /\b(?:[A-Z][A-Z\d_]{0,100}_\d{3,}|[A-Z][A-Z\d_]{0,100}_IP\d{3,}|REDACTED_[A-Z_]+)\b/g,
  )) {
    if (/^REDACTED_/.test(m[0])) busy.fill(1, m.index, m.index + m[0].length);
    else
      candidates.push({
        start: m.index,
        end: m.index + m[0].length,
        kind: "IDENTIFIER",
        protected: true,
        priority: 89,
        review: "Existing identifier. Confirm its meaning.",
      });
  }
  candidates.sort(
    (a, b) =>
      (b.priority ?? 0) - (a.priority ?? 0) ||
      b.end - b.start - (a.end - a.start) ||
      a.start - b.start,
  );
  for (const h of candidates) {
    if (h.end <= h.start || h.end > text.length || h.start < 0) continue;
    if (busy.subarray(h.start, h.end).includes(1)) {
      if (h.manual)
        warnings.add(
          "A manual rule overlapped a secret, field name or higher-priority rule.",
        );
      continue;
    }
    busy.fill(1, h.start, h.end);
    hits.push(h);
  }
  return {
    hits: hits.sort((a, b) => a.start - b.start),
    numeric,
    json,
    evidence,
  };
}
