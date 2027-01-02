import type { Row, Translation, Span } from "./types";

const roles: Record<string, string> = {
  DC: "Domain Controller",
  SQL: "SQL Server",
  WORKSTATION: "Workstation",
  WEB: "Web Server",
  FILESERVER: "File Server",
  FIREWALL: "Firewall",
  EXCHANGE: "Exchange Server",
};
export function context(
  rows: Row[],
  nat: Translation[],
  locations: Map<number, Row>,
) {
  const active = new Map(
    rows
      .filter((r) => !r.secret && r.spans.length > r.kept)
      .map((r) => [r.id, r]),
  );
  const lines = new Set<string>(),
    subnets = new Map<string, Set<string>>();
  const groups = new Map<string, Set<string>>();
  for (const r of active.values()) {
    if (r.kind === "CLIENT" && r.originals.length > 1)
      lines.add(r.name + " represents one organization with multiple aliases.");
    if (r.kind === "HOST" && !["Detected", "Client"].includes(r.classification))
      lines.add(r.name + " = " + (roles[r.classification] ?? r.classification));
    if (r.ip?.net) {
      const network = subnets.get(r.ip.net) ?? new Set<string>();
      network.add(r.name);
      subnets.set(r.ip.net, network);
    }
    for (const id of r.related) {
      const other = active.get(id);
      if (
        other &&
        r.name !== other.name &&
        r.id < other.id &&
        !(r.ip && other.ip)
      ) {
        const [first, second] = [r.name, other.name].sort();
        lines.add(first + " ↔ " + second);
      }
    }
  }
  for (const [net, ips] of subnets)
    lines.add(net + " = " + [...ips].join(", "));
  for (const n of nat) {
    const a = locations.get(n.original),
      b = locations.get(n.translated);
    if (!a || !b || !active.has(a.id) || !active.has(b.id)) continue;
    const pair = (r: Row, port: string) => r.name + (port ? ":" + port : "");
    lines.add(
      n.id +
        " · " +
        n.type +
        " · " +
        pair(a, n.port) +
        " → " +
        pair(b, n.newPort) +
        (n.time ? " · " + n.time : ""),
    );
    const group = groups.get(b.name) ?? new Set<string>();
    group.add(a.name);
    groups.set(b.name, group);
  }
  for (const [dest, items] of groups)
    if (items.size > 1)
      lines.add(
        [...items].join(", ") +
          " share the observed translated address " +
          dest +
          ".",
      );
  return lines.size
    ? "=== INVESTIGATION CONTEXT ===\n" + [...lines].join("\n") + "\n\n"
    : "";
}
export function forAI(s: string, ctx: string) {
  return s && ctx
    ? ctx + "=== SANITIZED INPUT ===\n" + s + "\n=== END OF SANITIZED INPUT ==="
    : s;
}
// Restore by a single token pass. Original aliases are never reinterpreted
// as placeholders and ambiguous replacements require an explicit decision.
export function restore(
  text: string,
  reverse: Map<string, string[]>,
  choices: Map<string, string> = new Map(),
) {
  const unknown = new Set<string>(),
    ambiguous = new Map<string, string[]>();
  const output = text.replace(
    /[\p{L}\p{M}\d_]+(?:-[\p{L}\p{M}\d_]+)*/gu,
    (word: string) => {
      const rid = reverse.has(word)
        ? null
        : (word.match(/^(DOMAIN_SID_\d+)(-\d+)$/) ??
          word.match(/^(CLIENT_\d+)(-[\p{L}\p{M}\d_-]+)$/u));
      const name = rid?.[1] ?? word;
      const originals = reverse.get(name);
      if (!originals) {
        if (/^[A-Z][A-Z0-9_]*_(?:IP)?\d{3,}$/.test(name)) unknown.add(name);
        return word;
      }
      const choice = choices.get(name);
      if (originals.length === 1) return originals[0] + (rid?.[2] ?? "");
      if (choice && originals.includes(choice))
        return choice + (rid?.[2] ?? "");
      ambiguous.set(name, originals);
      return word;
    },
  );
  return { output, unknown: [...unknown], ambiguous };
}
export function locationsByStart(rows: Row[], spans: Span[]) {
  const byId = new Map(rows.map((r) => [r.id, r]));
  return new Map(spans.map((s) => [s.start, byId.get(s.id)!]));
}
