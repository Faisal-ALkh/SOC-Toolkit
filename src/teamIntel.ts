import Papa from "papaparse";
import { classify } from "./ioc";

export type SenderRecord = {
  count: number;
  flagged: number;
  first?: string;
  last?: string;
  campaigns: string[];
  actions: string[];
  sources: string[];
};
export type TeamData = Map<string, SenderRecord>;
type Obj = Record<string, unknown>;
const asObject = (x: unknown): Obj =>
  x && typeof x === "object" && !Array.isArray(x) ? (x as Obj) : {};
const list = (x: unknown): unknown[] => (Array.isArray(x) ? x : []);
function day(x: unknown) {
  if (typeof x !== "string" && typeof x !== "number") return;
  const n = /^\d{10}$/.test(String(x))
    ? Number(x) * 1000
    : Date.parse(String(x));
  if (Number.isFinite(n) && n > 0 && n <= Date.now())
    return new Date(n).toISOString().slice(0, 10);
}
function unique(arr: string[], s: unknown) {
  if (
    typeof s === "string" &&
    s.length <= 80 &&
    /^[\p{L}\p{N} _().-]+$/u.test(s) &&
    arr.length < 6 &&
    !arr.includes(s)
  )
    arr.push(s);
}
// Data stays in memory for this tab. Retain only exact sender keys and summaries.
// Sender sightings are not evidence that the visible From address sent the mail.
export function teamIndex(text: string): TeamData {
  if (text.length > 5000000) throw Error("Use a file under 5 MB.");
  const found: TeamData = new Map();
  let seen = 0;
  function add(
    value: unknown,
    source: string,
    flag: boolean,
    when?: unknown,
    action?: unknown,
    campaign?: unknown,
  ) {
    if (++seen > 50000) throw Error("Limit the export to 50,000 rows.");
    if (typeof value !== "string" || value.length > 320 || !value.includes("@"))
      return;
    const row = classify(value.trim());
    if (row.type !== "Email") return;
    const key = row.value;
    const entry: SenderRecord = found.get(key) ?? {
      count: 0,
      flagged: 0,
      actions: [],
      campaigns: [],
      sources: [],
    };
    entry.count++;
    if (flag) entry.flagged++;
    const d = day(when);
    if (d) {
      if (!entry.first || entry.first > d) entry.first = d;
      if (!entry.last || entry.last < d) entry.last = d;
    }
    unique(entry.actions, action);
    unique(entry.campaigns, campaign);
    unique(entry.sources, source);
    found.set(key, entry);
  }
  const raw = text.trim();
  if (/^[\[{]/.test(raw)) {
    let root: unknown;
    try {
      root = JSON.parse(raw);
    } catch {
      throw Error("Invalid MISP JSON.");
    }
    function attr(x: unknown, evt?: Obj) {
      const a = asObject(x);
      if (
        a.type !== "email-src" ||
        a.deleted === true ||
        Number(a.deleted) === 1
      )
        return;
      const tags = [...list(a.Tag), ...list(evt?.Tag)].map((x) =>
        String(asObject(x).name || ""),
      );
      const tag = tags.find((s) => /^misp-galaxy:campaign=/i.test(s));
      add(
        a.value,
        "MISP",
        a.to_ids === true || Number(a.to_ids) === 1,
        a.first_seen || evt?.date || a.timestamp,
        undefined,
        tag?.split("=")[1]?.replace(/^"|"$/g, ""),
      );
    }
    const entries = asObject(root).response ?? root;
    for (const item of Array.isArray(entries) ? entries : [entries]) {
      const event = asObject(asObject(item).Event ?? item);
      attr(event);
      for (const a of list(event.Attribute)) attr(a, event);
      for (const ob of list(event.Object))
        for (const a of list(asObject(ob).Attribute)) attr(a, event);
    }
  } else {
    const csv = Papa.parse<Record<string, string>>(raw, {
      header: true,
      skipEmptyLines: "greedy",
      transformHeader: (h) => h.trim().toLowerCase(),
    });
    if (csv.errors.some((e) => e.code !== "UndetectableDelimiter"))
      throw Error("Check the export’s columns and separators.");
    for (const r of csv.data) {
      const status = (r.threattypes || r.verdict || "").trim();
      let labels: unknown[] = status.split(/[,;|]/);
      if (status.startsWith("[")) {
        try {
          labels = list(JSON.parse(status));
        } catch {
          labels = [];
        }
      }
      const flag = labels.some(
        (x) =>
          typeof x === "string" &&
          /^(?:phish(?:ing)?|malicious|malware|bec|suspicious)$/i.test(
            x.trim(),
          ),
      );
      add(
        r.senderfromaddress || r.sender || r.email || r["email-src"],
        r.senderfromaddress ? "Defender export" : "Team export",
        flag,
        r.timestamp || r.date || r.timegenerated,
        r.deliveryaction || r.action,
        r.campaign,
      );
    }
  }
  if (!found.size)
    throw Error("No sender addresses found. Check the export format.");
  return found;
}
export function teamSummary(data: TeamData | undefined, email: string) {
  if (!data) return "No team history loaded";
  const x = data.get(email);
  if (!x) return "No exact match in team data";
  return [
    x.count + " matching " + (x.count === 1 ? "record" : "records"),
    x.flagged + " flagged",
    x.first === x.last ? x.first : x.first + " to " + x.last,
    x.sources.join(", "),
    x.actions.join(", "),
    x.campaigns.length ? "Campaigns: " + x.campaigns.join(", ") : "",
  ]
    .filter(Boolean)
    .join(" · ");
}
