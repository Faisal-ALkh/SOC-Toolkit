import { classify } from "./ioc.ts";

const source = "sefinek/Blacklisted-Emails";
const maxBytes = 2_000_000;

// The publisher and the browser use the same exact-address normalization.
// Keep local part case, punctuation, dots and tags. Canonicalize only the host.
export function mailboxAddress(input: string) {
  const row = classify(input.trim());
  return row.type === "Email" && row.scope === "Public" && !row.issue
    ? row.value
    : undefined;
}

export type MailboxSnapshot = {
  source: string;
  version: number;
  synced: string;
  count: number;
  sha256: string[];
};

export function parseMailboxSnapshot(text: string): MailboxSnapshot {
  if (text.length > maxBytes) throw Error("Unavailable");
  let data: MailboxSnapshot;
  try {
    data = JSON.parse(text);
  } catch {
    throw Error("Unavailable");
  }
  if (
    data?.source !== source ||
    data.version !== 1 ||
    typeof data.synced !== "string" ||
    !Array.isArray(data.sha256) ||
    data.count !== data.sha256.length ||
    data.count < 100 ||
    data.count > 25000 ||
    data.sha256.some(
      (entry, i) =>
        typeof entry !== "string" ||
        !/^[0-9a-f]{64}$/.test(entry) ||
        (i > 0 && entry <= data.sha256[i - 1]),
    )
  )
    throw Error("Unavailable");
  const stamp = Date.parse(data.synced);
  if (
    !(stamp > 0 && stamp <= Date.now() + 3600000) ||
    new Date(stamp).toISOString() !== data.synced
  )
    throw Error("Unavailable");
  // Reconstruct only known fields so the build cannot republish arbitrary data
  // from a previous deployment.
  return {
    source,
    version: 1,
    synced: data.synced,
    count: data.count,
    sha256: data.sha256,
  };
}

export async function localMailbox(
  email: string,
  signal: AbortSignal,
): Promise<Record<string, string>> {
  signal.throwIfAborted();
  const address = mailboxAddress(email);
  if (!address) throw Error("Unavailable");
  const hash = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(address),
  );
  const hex = Array.from(new Uint8Array(hash), (b) =>
    b.toString(16).padStart(2, "0"),
  ).join("");
  signal.throwIfAborted();
  // Same asset for every lookup. Neither the address nor its digest is sent.
  const path =
    (import.meta.env?.BASE_URL ?? "/SOC-Toolkit/") + "network/mailbox.json";
  const response = await fetch(path, {
    signal,
    mode: "same-origin",
    credentials: "omit",
    redirect: "error",
    referrerPolicy: "no-referrer",
    cache: "no-cache",
  });
  if (response.status !== 200 || !response.body) throw Error("Unavailable");
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let text = "",
    size = 0;
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > maxBytes) {
      await reader.cancel();
      throw Error("Unavailable");
    }
    text += decoder.decode(value, { stream: true });
  }
  signal.throwIfAborted();
  const snapshot = parseMailboxSnapshot(text + decoder.decode());
  const result: Record<string, string> = {
    Lookup: snapshot.sha256.includes(hex)
      ? "Listed"
      : "No match in this snapshot",
    "Match scope": "Exact email address",
    "Last synced": snapshot.synced,
  };
  if (Date.now() - Date.parse(snapshot.synced) > 72 * 3600000)
    result.Freshness = "Historical snapshot · over 72 hours old";
  return result;
}
