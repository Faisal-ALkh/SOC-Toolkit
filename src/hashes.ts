const asset =
  (import.meta.env?.BASE_URL ?? "/SOC-Toolkit/") + "network/hashes.json";
const maxBytes = 5_000_000;
const algorithms = {
  32: ["md5", "MD5"],
  40: ["sha1", "SHA-1"],
  64: ["sha256", "SHA-256"],
} as const;

function normalize(value: string) {
  const spec = algorithms[value.length as keyof typeof algorithms];
  if (!spec || !/^[a-f0-9]+$/i.test(value)) throw Error("Unsupported hash");
  return { algorithm: spec[0], label: spec[1], digest: value.toLowerCase() };
}

function unavailable(): never {
  throw Error("Unavailable");
}

export async function hashEvidence(
  value: string,
  signal: AbortSignal,
): Promise<Record<string, string>> {
  const { algorithm, label, digest } = normalize(value);
  signal.throwIfAborted();
  const response = await fetch(asset, {
    signal,
    mode: "same-origin",
    credentials: "omit",
    referrerPolicy: "no-referrer",
    redirect: "error",
    cache: "no-cache",
  });
  if (!response.ok || !response.body) unavailable();
  const reader = response.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let length = 0;
  let content = "";
  for (;;) {
    const part = await reader.read();
    if (part.done) break;
    length += part.value.byteLength;
    if (length > maxBytes) {
      await reader.cancel();
      unavailable();
    }
    content += decoder.decode(part.value, { stream: true });
  }
  signal.throwIfAborted();
  const data = JSON.parse(content + decoder.decode());
  const entries = data?.hashes?.[algorithm];
  if (
    data?.version !== 1 ||
    typeof data.commit !== "string" ||
    !/^[a-f\d]{40}$/.test(data.commit) ||
    typeof data.date !== "string" ||
    !Number.isFinite(Date.parse(data.date)) ||
    Date.parse(data.date) > Date.now() + 3600000 ||
    !Array.isArray(entries) ||
    !entries.length ||
    entries.length > 30000 ||
    !entries.every(
      (entry: unknown) =>
        typeof entry === "string" &&
        entry.length === digest.length &&
        /^[a-f0-9]+$/.test(entry),
    )
  )
    unavailable();
  const match = entries.includes(digest);
  return {
    "List check": match
      ? "Exact match in ESET Research sample hashes"
      : "No match in this snapshot",
    Algorithm: label,
    "Source date": new Date(data.date).toISOString(),
    "Source commit": data.commit,
    Coverage:
      "Published ESET Research malware investigations. The date refers to the repository revision.",
    Interpretation: match
      ? "A matching digest does not verify the file's identity or signature."
      : "Unlisted files may still be malicious.",
    Attribution:
      "ESET Research · https://github.com/eset/malware-ioc · BSD-2-Clause",
  };
}
