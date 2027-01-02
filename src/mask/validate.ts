import type { MaskConfig, Span, Row, Translation } from "./types";
import Papa from "papaparse";
import { secrets } from "./secrets";
import { network, networkWarnings } from "./network";
import { escape } from "./parse";
const parseCSV = Papa.parse;
const evidence =
  /(?:\b(?:event[_ .]?id|file[_ .]?size|(?:source|destination|src|dest|dst|translated(?:source|destination))?port|protocol|processname|filename|pid|ppid|logonid|connectionid|sha256|md5|status|timestamp|version|processguid)["']?[ \t]*[:=][ \t]*["']?[\w.+:/-]+|\b\d{4}-\d\d-\d\d(?:[ T]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?)?|\b[\w.-]+\.(?:exe|dll|sys|msi|ps1)\b)/gi;
function fingerprint(s: string) {
  return s.match(evidence)?.join("\n") ?? "";
}
function validJson(text: string) {
  try {
    JSON.parse(text);
    return true;
  } catch {
    return false;
  }
}
export function verify(
  source: string,
  out: string,
  c: MaskConfig,
  rows: Row[],
  spans: Span[],
  nat: Translation[],
  json: boolean,
  warnings: Set<string>,
  blocked: Set<string>,
) {
  for (const issue of networkWarnings(c)) warnings.add(issue);
  if (
    secrets(out).length ||
    /(?:[?&](?:code|auth|key|secret|token|access_token|sessionid|pwd|password)=|(?:^|\s)(?:authorization|cookie):\s*(?:Bearer\s+|Basic\s+)?)(?!\[REDACTED_)[^\s&"'<>{}\[\]]{3,}/im.test(
      out.replace(/(?:Bearer|Basic) \[REDACTED_\w+\]/gi, "[REDACTED_TOKEN]"),
    )
  ) {
    blocked.add(
      "Possible credential remains. Mask the value or remove it before copying.",
    );
  }
  if (json && !validJson(out))
    blocked.add("The result changed JSON syntax. Review custom masks.");
  if (!json && source.trimStart().startsWith("{")) {
    const a = source.split("\n"),
      b = out.split("\n");
    if (
      a.some(
        (s, i) => s.trim().startsWith("{") && validJson(s) && !validJson(b[i]),
      )
    )
      blocked.add("Review a changed JSON record before copying.");
  }
  const header = source.split(/\r?\n/, 1)[0];
  if (
    !json &&
    /^[\p{L}\d_" .\t,-]+$/u.test(header) &&
    /[,\t]/.test(header) &&
    source.includes("\n")
  ) {
    const dialect = { delimiter: header.includes("\t") ? "\t" : "," };
    const original = parseCSV<string[]>(source, dialect),
      result = parseCSV<string[]>(out, dialect);
    if (
      !original.errors.length &&
      (result.errors.length ||
        original.data.length !== result.data.length ||
        original.data.some((r, i) => r.length !== result.data[i]?.length))
    )
      blocked.add(
        "The number of fields or records changed. Check CSV quoting before copying.",
      );
  }
  if (
    source.trimStart().startsWith("<") &&
    source.match(/<\/?[\w:.-]+/g)?.join(" ") !==
      out.match(/<\/?[\w:.-]+/g)?.join(" ")
  )
    blocked.add("Review the changed XML structure.");
  if (fingerprint(source) !== fingerprint(out))
    warnings.add(
      "Technical evidence changed. Check edited fields before sharing.",
    );
  if (source.split("\n").length !== out.split("\n").length)
    warnings.add("A multiline value changed the line count.");
  // Match known original values only in untouched segments. A repeated name
  // in free text may refer to a different person, so request confirmation.
  const originals = new Set<string>();
  for (const r of rows)
    if (!r.secret && !r.protected)
      for (const v of r.originals)
        if (v.length >= 3 && /\p{L}/u.test(v)) originals.add(v.toLowerCase());
  let from = 0;
  function checkUntouched(part: string) {
    for (const word of part.matchAll(/[\p{L}\p{M}\d_.-]+/gu))
      if (originals.has(word[0].replace(/\.$/, "").toLowerCase())) {
        warnings.add(
          "A mapped name also occurs in unmasked text. Find it in the original and confirm the match.",
        );
        return;
      }
  }
  for (const s of spans) {
    checkUntouched(out.slice(from, s.outStart));
    from = s.outEnd;
  }
  checkUntouched(out.slice(from));
  const retained = new Set(
    rows
      .filter((r) => r.kept)
      .flatMap((r) => r.originals.map((o) => o.toLowerCase())),
  );
  const terms = [
    ...c.aliases,
    ...c.domains,
    ...c.publicDomains,
    ...c.keywords,
  ].filter(Boolean);
  const sensitive = new Set(
    [...terms, ...c.prefixes]
      .map((t) => t.trim().toLowerCase())
      .filter(Boolean),
  );
  for (const r of rows)
    if (!r.secret) {
      const labels = [r.ip?.net, r.name].filter(Boolean) as string[];
      if (
        labels.some(
          (l) =>
            originals.has(l.toLowerCase()) ||
            l
              .toLowerCase()
              .split(/[_-]/)
              .some(
                (p) =>
                  sensitive.has(p) &&
                  ![
                    "host",
                    "client",
                    "domain",
                    "ip",
                    "net",
                    "user",
                    "file",
                    "public",
                    "private",
                    "server",
                  ].includes(p),
              ),
        )
      ) {
        blocked.add(
          "A replacement or subnet label contains identifying text. Choose a neutral label before copying.",
        );
      }
    }
  if (terms.length) {
    const re = new RegExp(
      "(?<![\\p{L}\\p{N}])(?:" +
        terms.map(escape).join("|") +
        ")(?![\\p{L}\\p{N}])",
      "giu",
    );
    if ([...out.matchAll(re)].some((m) => !retained.has(m[0].toLowerCase())))
      warnings.add(
        "A configured client term remains. Review the original text.",
      );
  }
  if (
    network(out, c).some(
      (h) =>
        !h.protected && !retained.has(out.slice(h.start, h.end).toLowerCase()),
    )
  )
    warnings.add("An address may still be visible.");
  for (const [pattern, issue] of [
    [/\b[\w.+-]+@[\w-]+\.[\w.-]+/g, "An email address may still be visible."],
    [
      /\b[a-z]{2,12}-(?:dc|pc|ws|sql|web|srv|fw|vpn)\d+\b/gi,
      "Review a possible remaining hostname.",
    ],
    [
      /https?:\/\/[^\s"'<>]+[?&](?:\w+)=/gi,
      "Review URL parameters before sharing.",
    ],
    [/\b(?:[a-z\d+/]{50,}={1,2})\b/gi, "Review possible encoded content."],
  ] as const)
    if (
      [...out.matchAll(pattern)].some((m) => !retained.has(m[0].toLowerCase()))
    )
      warnings.add(issue);
  const starts = new Set(spans.map((s) => s.start));
  for (const n of nat)
    if (!starts.has(n.original) || !starts.has(n.translated))
      blocked.add("A translation endpoint was lost.");
  let prev = 0,
    last = 0;
  const map = new Map(rows.map((r) => [r.id, r]));
  for (const s of spans) {
    const row = map.get(s.id)!;
    const written = out.slice(s.outStart, s.outEnd);
    const target = s.kept ? source.slice(s.start, s.end) : row.name;
    if (
      source.slice(prev, s.start) !== out.slice(last, s.outStart) ||
      (written !== target && written !== JSON.stringify(target))
    )
      blocked.add("Mapping inconsistency. Review the selected ranges.");
    prev = s.end;
    last = s.outEnd;
  }
  if (source.slice(prev) !== out.slice(last))
    blocked.add("Some source text changed outside a mask.");
}
