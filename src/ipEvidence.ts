import ip from "ipaddr.js";
import type { Evidence } from "./providers";

export const feedUrl =
  (import.meta.env?.BASE_URL ?? "/SOC-Toolkit/") + "network/ipsum.txt";
export function reverseName(v: string) {
  const bytes = ip.parse(v).toByteArray();
  if (bytes.length === 4) return bytes.reverse().join(".") + ".in-addr.arpa";
  return (
    bytes
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("")
      .split("")
      .reverse()
      .join(".") + ".ip6.arpa"
  );
}
export function geoInfo(d: Record<string, unknown>, address: string): Evidence {
  if (!d || typeof d.ip !== "string" || ip.parse(d.ip).toString() !== address)
    throw Error("Unavailable");
  const out: Evidence = {};
  const names: Record<string, string> = {
    city: "city",
    region: "region",
    country: "country",
    country_code: "country code",
    organization_name: "as name",
    timezone: "time zone",
  };
  for (const [k, label] of Object.entries(names)) {
    const v = d[k];
    if (
      typeof v === "string" &&
      v.length <= 256 &&
      v.trim() &&
      !/^(?:nil|null|unknown|n\/a|-|undefined)$/i.test(v.trim())
    )
      out[label] = v.trim();
  }
  if (/^[A-Z]{2}$/.test(out["country code"]))
    out.Flag = String.fromCodePoint(
      ...Array.from(out["country code"], (x) => 127397 + x.charCodeAt(0)),
    );
  if (d.continent_code) {
    const name = (
      {
        AF: "Africa",
        AN: "Antarctica",
        AS: "Asia",
        EU: "Europe",
        NA: "North America",
        OC: "Oceania",
        SA: "South America",
      } as Record<string, string>
    )[String(d.continent_code)];
    if (typeof name === "string") out.continent = name;
  }
  const asn = Number(d.asn);
  if (Number.isSafeInteger(asn) && asn > 0 && asn !== 64512 && asn < 4294967295)
    out.asn = "AS" + asn;
  if (
    d.accuracy &&
    Number.isFinite(Number(d.accuracy)) &&
    Number(d.accuracy) > 0
  )
    out["Accuracy radius"] = Number(d.accuracy) + " km";
  return out;
}
export function feedResult(
  text: string,
  address: string,
  now = Date.now(),
): Evidence {
  const stamp = Date.parse(text.match(/^# Last update: (.+)$/m)?.[1] || "");
  if (
    !text.startsWith("# IPsum Threat Intelligence Feed") ||
    !Number.isFinite(stamp) ||
    stamp > now + 86400000 ||
    !/\n\d{1,3}(?:\.\d{1,3}){3}\t\d+\r?\n?$/.test(text)
  )
    throw Error("Unavailable");
  const needle = "\n" + address + "\t";
  const index = text.indexOf(needle);
  const count =
    index < 0
      ? 0
      : Number(
          text
            .slice(index + needle.length, index + needle.length + 10)
            .split(/\r?\n/)[0],
        );
  if (!Number.isSafeInteger(count) || count < 0 || (index >= 0 && !count))
    throw Error("Unavailable");
  const out: Evidence = {
    "List check": count
      ? "Listed by " +
        count +
        " contributing " +
        (count === 1 ? "blocklist" : "blocklists")
      : "No match in this snapshot",
    "Feed updated": new Date(stamp).toISOString(),
  };
  if (now - stamp > 72 * 3600000)
    out.Freshness = "Over 72 hours old. Historical evidence only.";
  out.Interpretation =
    "Counts are source lists, not independent detections. Absence does not establish safety.";
  return out;
}
