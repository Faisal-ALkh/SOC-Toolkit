import { feedKey, type FeedKind } from "./feedKey.ts";

type Snapshot = { date: string; entries: Map<string, string> };
const shared = new Map<FeedKind, { until: number; snapshot: Snapshot }>();
const limit = 24 * 1024 * 1024;

export function parseObservations(kind: FeedKind, text: string): Snapshot {
  const end = text.indexOf("\n");
  if (end < 1 || end > 256 || text.length > limit || !text.endsWith("\n"))
    throw Error("Incomplete indicator data");
  const header = JSON.parse(text.slice(0, end));
  const date = Date.parse(header.date);
  if (
    header.version !== 1 ||
    header.kind !== kind ||
    !Number.isSafeInteger(header.count) ||
    header.count < 1 ||
    header.count > 250000 ||
    !Number.isFinite(date) ||
    date > Date.now() + 3600000
  )
    throw Error("Invalid indicator data");
  const entries = new Map<string, string>();
  let prev = "";
  for (const line of text.slice(end + 1, -1).split("\n")) {
    const id = line.slice(0, 44);
    const detail = line.slice(44);
    if (
      !/^[A-Za-z0-9+/]{43}=$/.test(id) ||
      id <= prev ||
      (kind === "phishing"
        ? detail !== ""
        : !/^\d{4}-\d\d-\d\d(?:#[A-Za-z0-9_-]{1,32}(?: #[A-Za-z0-9_-]{1,32}){0,3})?$/.test(
            detail,
          ) || !Number.isFinite(Date.parse(detail.slice(0, 10))))
    )
      throw Error("Invalid indicator row");
    entries.set(id, detail);
    prev = id;
  }
  if (entries.size !== header.count) throw Error("Incomplete indicator list");
  return { date: new Date(date).toISOString(), entries };
}

async function load(kind: FeedKind, signal: AbortSignal) {
  const cached = shared.get(kind);
  if (cached && cached.until > Date.now()) return cached.snapshot;
  const url =
    (import.meta.env?.BASE_URL ?? "/SOC-Toolkit/") + "network/" + kind + ".idx";
  const r = await fetch(url, {
    signal,
    credentials: "omit",
    mode: "same-origin",
    referrerPolicy: "no-referrer",
    cache: "no-cache",
    redirect: "error",
  });
  if (r.status !== 200 || !r.body) throw Error("Unavailable");
  let size = 0;
  const stream = r.body
    .pipeThrough(new DecompressionStream("gzip"), { signal })
    .pipeThrough(
      new TransformStream<Uint8Array, Uint8Array>({
        transform(chunk, ctrl) {
          size += chunk.length;
          if (size > limit) throw Error("Oversized indicator data");
          ctrl.enqueue(chunk);
        },
      }),
    );
  const text = await new Response(stream).text();
  signal.throwIfAborted();
  const snapshot = parseObservations(kind, text);
  shared.set(kind, { snapshot, until: Date.now() + 15 * 60000 });
  return snapshot;
}

export async function observationKey(kind: FeedKind, value: string) {
  const normalized = feedKey(kind, value);
  if (!normalized) throw Error("Invalid indicator");
  const bytes = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(normalized),
  );
  return btoa(String.fromCharCode(...new Uint8Array(bytes)));
}

export async function observation(
  kind: FeedKind,
  value: string,
  signal: AbortSignal,
): Promise<Record<string, string>> {
  signal.throwIfAborted();
  const id = await observationKey(kind, value);
  const { date, entries } = await load(kind, signal);
  signal.throwIfAborted();
  const detail = entries.get(id);
  const result: Record<string, string> = {
    "List check":
      detail === undefined
        ? "No match in this snapshot"
        : kind === "phishing"
          ? "Exact URL listed for phishing"
          : "Exact match in community reports",
    "Source date": date,
    "Match scope":
      kind === "domain"
        ? "Exact hostname"
        : kind === "file"
          ? "Exact file hash"
          : "Full URL including path",
    Coverage:
      kind === "phishing"
        ? "Phishing.Database active list at collection time."
        : "TweetFeed annual snapshot. Community reports can contain errors.",
  };
  if (detail) {
    result["Last reported"] = detail.slice(0, 10);
    if (detail.length > 10) result["Reported tags"] = detail.slice(10);
  }
  if (Date.now() - Date.parse(date) > 72 * 3600000)
    result.Freshness = "Over 72 hours old. Historical evidence only.";
  return result;
}
