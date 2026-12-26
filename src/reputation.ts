import type { Evidence } from "./providers";

export const snapshotUrl =
  (import.meta.env?.BASE_URL ?? "/SOC-Toolkit/") + "network/reputation.json";
export type SourceName = "CINS Army" | "Feodo Tracker";
type Botnet = {
  ip: string;
  malware: string;
  firstSeen: string;
  lastOnline: string;
};
type Snapshot = {
  version: number;
  cins?: { retrieved: string; ips: string[] };
  feodo?: { retrieved: string; entries: Botnet[] };
};

function unavailable(): never {
  throw Error("Unavailable");
}

export function snapshotResult(
  source: SourceName,
  record: unknown,
  address: string,
  now = Date.now(),
): Evidence {
  const data = record as Snapshot;
  if (data?.version !== 1) unavailable();
  const when =
    source === "CINS Army" ? data.cins?.retrieved : data.feodo?.retrieved;
  const stamp = Date.parse(when || "");
  if (
    typeof when !== "string" ||
    !Number.isFinite(stamp) ||
    stamp > now + 3600000
  )
    unavailable();
  const out: Evidence = { "Snapshot retrieved": new Date(stamp).toISOString() };
  if (now - stamp > 72 * 3600000)
    out.Freshness = "Over 72 hours old. Historical evidence only.";
  if (source === "CINS Army") {
    const ips = data.cins?.ips;
    if (
      !Array.isArray(ips) ||
      !ips.length ||
      !ips.every((x) => typeof x === "string")
    )
      unavailable();
    out["List check"] = ips.includes(address)
      ? "Listed in CINS Army"
      : "No match in this snapshot";
    out.Coverage = "Suspicious IP activity reported by CINS sensors.";
  } else {
    const entries = data.feodo?.entries;
    if (
      !Array.isArray(entries) ||
      !entries.every((entry) => entry && typeof entry.ip === "string")
    )
      unavailable();
    const last = entries
      .map((x) => x.lastOnline)
      .filter(Boolean)
      .sort()
      .at(-1);
    if (last) out["Latest source observation"] = last;
    if (!last || !(Date.parse(last.slice(0, 10)) >= now - 31 * 86400000))
      out.Freshness = "Historical records only. Current coverage unknown.";
    const hits = entries.filter((x) => x.ip === address);
    if (hits.length) {
      out["List check"] = "Historical botnet infrastructure match";
      for (const [field, label] of [
        ["malware", "Malware"],
        ["firstSeen", "First seen"],
        ["lastOnline", "Last online"],
      ] as const) {
        const values = hits
          .map((x) => x[field])
          .filter(
            (x) => typeof x === "string" && x.length > 0 && x.length <= 128,
          );
        if (values.length) out[label] = [...new Set(values)].join(", ");
      }
    } else
      out["List check"] = entries.length
        ? "No match in recorded history"
        : "Empty snapshot";
    out.Coverage =
      "Reported botnet command and control addresses. IP assignments can change.";
  }
  return out;
}
