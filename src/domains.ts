import { parse } from "tldts";

const path =
  (import.meta.env?.BASE_URL ?? "/SOC-Toolkit/") +
  "network/tif.mini-onlydomains.txt";
export const domainFeedLimit = 6 * 1024 * 1024;
const source = "https://github.com/hagezi/dns-blocklists";

function validHost(host: string) {
  return (
    host.length <= 253 &&
    host.includes(".") &&
    host
      .split(".")
      .every((part) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(part))
  );
}

// Shared between the build and browser so a truncated snapshot cannot be
// mistaken for a negative result. Only parse data, never navigate to a host.
export function parseDomainFeed(text: string) {
  const modified = text.match(/^# Last modified: (.+)$/m)?.[1] ?? "";
  const stamp = Date.parse(modified);
  const total = Number(text.match(/^# Number of entries: (\d+)$/m)?.[1]);
  const expires = Number(text.match(/^# Expires: (\d+) hours?$/m)?.[1]);
  if (
    text.length > domainFeedLimit ||
    !text.startsWith("# Title: HaGeZi's Threat Intelligence Feeds - mini") ||
    !text.includes("# License: " + source + "/blob/main/LICENSE") ||
    !text.includes("# Syntax: Domains (without subdomains)") ||
    !/^\d{1,2} [A-Za-z]{3} \d{4} \d\d:\d\d UTC$/.test(modified) ||
    !Number.isFinite(stamp) ||
    stamp > Date.now() + 3600000 ||
    !Number.isSafeInteger(total) ||
    total < 1 ||
    total > 300000 ||
    !Number.isSafeInteger(expires) ||
    expires < 1 ||
    expires > 168
  )
    throw Error("Invalid domain snapshot header");
  const entries = new Set<string>();
  for (const line of text.split(/\r?\n/)) {
    if (!line || line.startsWith("#")) continue;
    if (!validHost(line) || entries.has(line))
      throw Error("Invalid domain snapshot entry");
    entries.add(line);
  }
  if (entries.size !== total) throw Error("Incomplete domain snapshot");
  return { entries, stamp, expires };
}

async function load(signal: AbortSignal) {
  const r = await fetch(path, {
    signal: AbortSignal.any([signal, AbortSignal.timeout(20000)]),
    credentials: "omit",
    referrerPolicy: "no-referrer",
    redirect: "error",
    mode: "same-origin",
    cache: "no-cache",
  });
  if (!r.body || r.status !== 200) throw Error("Domain snapshot unavailable");
  let size = 0;
  const stream = r.body.pipeThrough(
    new TransformStream<Uint8Array, Uint8Array>({
      transform(chunk, controller) {
        size += chunk.length;
        if (size > domainFeedLimit) throw Error("Oversized domain snapshot");
        controller.enqueue(chunk);
      },
    }),
  );
  const text = await new Response(stream).text();
  signal.throwIfAborted();
  return parseDomainFeed(text);
}

// Cache the common list only. Never store any query value or lookup result.
let shared:
  { snapshot: ReturnType<typeof parseDomainFeed>; until: number } | undefined;
export async function domainEvidence(
  host: string,
  signal: AbortSignal,
): Promise<Record<string, string>> {
  signal.throwIfAborted();
  const name = host.toLowerCase().replace(/\.$/, "");
  if (!validHost(name)) return {};
  const parsed = parse(name, { allowPrivateDomains: true });
  const root = parsed.domain;
  if (
    (!parsed.isIcann && !parsed.isPrivate) ||
    !root ||
    (name !== root && !name.endsWith("." + root))
  )
    return {};
  if (!shared || shared.until <= Date.now()) {
    const snapshot = await load(signal);
    signal.throwIfAborted();
    shared = { snapshot, until: Date.now() + 15 * 60 * 1000 };
  }
  const { entries, stamp, expires } = shared.snapshot;
  const data: Record<string, string> = {
    "List check": "No match in this snapshot",
    "Source date": new Date(stamp).toISOString(),
  };
  if (Date.now() - stamp > expires * 3600000)
    data.Freshness =
      "Past the source refresh interval. Historical evidence only.";
  // Only remove whole labels. Never cross a public or private suffix such
  // as co.uk or github.io, even when the suffix itself appears in the feed.
  let part = name;
  while (true) {
    if (entries.has(part)) {
      data["Matched domain"] = part;
      data["List check"] =
        part === name ? "Domain listed" : "Parent domain listed";
      break;
    }
    if (part === root) break;
    part = part.slice(part.indexOf(".") + 1);
  }
  return data;
}
