import { observationKey } from "./observations.ts";

// The daily build groups distinct URLs by their exact normalized hostname.
// Neither the address nor its digest is included in a network request.
type Kind = "mail-phishing" | "mail-tweetfeed";
type RecordData = { count: number; day?: string; tags?: string };
type Snapshot = { date: string; entries: Map<string, RecordData> };
const cache = new Map<Kind, { snapshot: Snapshot; until: number }>();
const maxSize = 24 * 1024 * 1024;

export function parseMailHistory(kind: Kind, text: string): Snapshot {
  const end = text.indexOf("\n");
  if (end < 1 || end > 256 || text.length > maxSize || !text.endsWith("\n"))
    throw Error("Invalid history file");
  const header = JSON.parse(text.slice(0, end));
  const stamp = Date.parse(header.date);
  if (
    header.kind !== kind ||
    header.version !== 1 ||
    !Number.isSafeInteger(header.count) ||
    header.count < 1 ||
    header.count > 250000 ||
    !(stamp > 0 && stamp <= Date.now() + 3600000) ||
    new Date(stamp).toISOString() !== header.date
  )
    throw Error("Invalid history snapshot");
  const entries = new Map<string, RecordData>();
  let prev = "";
  let total = 0;
  for (const line of text.slice(end + 1, -1).split("\n")) {
    const key = line.slice(0, 44);
    const data = line
      .slice(44)
      .match(
        /^([1-9]\d{0,5})(?: (\d{4}-\d\d-\d\d)(#[a-zA-Z0-9_-]{1,32}(?: #[a-zA-Z0-9_-]{1,32}){0,3})?)?$/,
      );
    if (
      !/^[a-zA-Z0-9+/]{43}=$/.test(key) ||
      key <= prev ||
      !data ||
      (kind === "mail-tweetfeed") !== !!data[2]
    )
      throw Error("Invalid history record");
    const [, amount, day, tags] = data;
    const count = Number(amount);
    total += count;
    if (
      total > 250000 ||
      (day &&
        (!(Date.parse(day) > 0 && Date.parse(day) <= stamp) ||
          new Date(day).toISOString().slice(0, 10) !== day))
    )
      throw Error("Invalid history data");
    entries.set(key, { count, day, tags });
    prev = key;
  }
  if (entries.size !== header.count) throw Error("Incomplete history file");
  return { date: header.date, entries };
}

async function load(kind: Kind, signal: AbortSignal) {
  signal.throwIfAborted();
  const prior = cache.get(kind);
  if (prior && prior.until > Date.now()) return prior.snapshot;
  const path = (import.meta.env?.BASE_URL ?? "/SOC-Toolkit/") + "network/";
  const res = await fetch(path + kind + ".idx", {
    signal,
    mode: "same-origin",
    credentials: "omit",
    redirect: "error",
    referrerPolicy: "no-referrer",
    cache: "no-cache",
  });
  if (res.status !== 200 || !res.body) throw Error("Unavailable");
  const limit = (max: number) => {
    let bytes = 0;
    return new TransformStream<
      Uint8Array<ArrayBuffer>,
      Uint8Array<ArrayBuffer>
    >({
      transform(part, controller) {
        bytes += part.length;
        if (bytes > max) throw Error("Oversized history file");
        controller.enqueue(part);
      },
    });
  };
  const stream = res.body
    .pipeThrough(limit(maxSize / 2), { signal })
    .pipeThrough(new DecompressionStream("gzip"))
    .pipeThrough(limit(maxSize));
  const text = await new Response(stream).text();
  signal.throwIfAborted();
  const snapshot = parseMailHistory(kind, text);
  cache.set(kind, { snapshot, until: Date.now() + 15 * 60000 });
  return snapshot;
}

export async function mailHistory(
  domain: string,
  signal: AbortSignal,
): Promise<Record<string, string>> {
  signal.throwIfAborted();
  const key = await observationKey("domain", domain);
  const results = await Promise.allSettled([
    load("mail-phishing", signal),
    load("mail-tweetfeed", signal),
  ]);
  signal.throwIfAborted();
  if (results.every((x) => x.status === "rejected")) throw Error("Unavailable");
  const out: Record<string, string> = {};
  let any = false,
    recent = false,
    partial = false;
  results.forEach((item, i) => {
    const source = i ? "TweetFeed" : "Phishing.Database";
    if (item.status === "rejected") {
      out[source] = "Unavailable";
      partial = true;
      return;
    }
    const { date, entries } = item.value;
    const hit = entries.get(key);
    const stale = Date.now() - Date.parse(date) > 72 * 3600000;
    if (stale) partial = true;
    const label = hit
      ? hit.count + (hit.count === 1 ? " URL" : " URLs")
      : "No match";
    out[source] =
      label +
      " · snapshot " +
      date.slice(0, 10) +
      (stale ? " (historical)" : "");
    if (!hit) return;
    any = true;
    // A recently downloaded annual feed can contain a much older report.
    if (
      !stale &&
      (!hit.day || Date.now() - Date.parse(hit.day) <= 30 * 86400000)
    )
      recent = true;
    if (hit.day) out["Last reported"] = hit.day;
    if (hit.tags) out.Tags = hit.tags;
  });
  out["URL history"] = any
    ? "Reported URL host"
    : partial
      ? "No match · partial coverage"
      : "No match in this snapshot";
  if (partial)
    out["Incomplete response"] =
      "One or more sources unavailable or out of date.";
  if (any && !recent) out.Freshness = "Historical URL evidence only.";
  out["Match scope"] =
    "Exact host of reported URLs. Shared hosting is possible. This does not identify the sender.";
  return out;
}
