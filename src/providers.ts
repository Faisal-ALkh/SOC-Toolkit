import { parse } from "tldts";
import { classify, type Row } from "./ioc";
import type { Config } from "./config";
export type Evidence = Record<string, string>;
export type Card = {
  name: string;
  status: string;
  link?: string;
  time?: string;
  data?: Evidence;
};
export type Plan = Card & { get?: (signal: AbortSignal) => Promise<Evidence> };
const vt = "https://www.virustotal.com/gui/";
const registries: Record<string, string> = {
  com: "https://rdap.verisign.com/com/v1/",
  net: "https://rdap.verisign.com/net/v1/",
  org: "https://rdap.publicinterestregistry.org/rdap/",
};
export function defang(v: string) {
  return v.replace(/^http/, "hxxp").replaceAll(".", "[.]");
}
export function sensitive(v: string) {
  const u = new URL(v);
  return !!(
    u.username ||
    u.password ||
    /[#?@%]|(?:pass|token|auth|session|secret|key|login|bearer|reset|invite|oauth|sig=)|[a-z\d_-]{20}/i.test(
      v,
    ) ||
    /[:=;]/.test(u.pathname)
  );
}
export function inspect(row: Row) {
  const data: Evidence = { Type: row.type };
  if (row.scope) data.Scope = row.scope;
  if (row.issue) data.Review = row.issue;
  if (row.type === "Domain" || row.type === "URL") {
    const d = parse(row.host || row.value);
    if (d.domain) data["Registrable domain"] = d.domain;
    if (d.subdomain) data.Subdomain = d.subdomain;
    if (d.publicSuffix) data.Suffix = d.publicSuffix;
    if (row.host) {
      const u = new URL(row.value);
      Object.assign(data, {
        Scheme: u.protocol,
        Hostname: u.hostname,
        Port:
          row.value.match(/^https?:\/\/[^/?#]*:(\d+)(?:[/?#]|$)/i)?.[1] ||
          "Default",
        Path: u.pathname,
        Extension: u.pathname.match(/\.([^.\/]+)$/)?.[1] || "None",
        Parameters: JSON.stringify([...u.searchParams]),
        Encoded: u.pathname + u.search,
      });
      try {
        data.Decoded = decodeURIComponent(u.pathname + u.search);
      } catch {
        data.Decoded = "Invalid percent encoding";
      }
    }
  }
  if (/^(SHA|MD5)/.test(row.type)) data["Digital signature"] = "Unknown";
  return data;
}
async function read(url: string, signal: AbortSignal, token = "") {
  const r = await fetch(url, {
    signal,
    credentials: "omit",
    referrerPolicy: "no-referrer",
    cache: "no-store",
    redirect: "error",
    headers: token ? { Authorization: "Bearer " + token } : {},
  });
  if (!r.ok)
    throw Error(
      r.status === 429
        ? "Quota exceeded"
        : [401, 403].includes(r.status)
          ? "Authentication failed"
          : r.status === 404
            ? "No report"
            : "Unavailable",
    );
  if (!r.body) return {};
  const reader = r.body.getReader(),
    decoder = new TextDecoder();
  let s = "";
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    s += decoder.decode(value, { stream: true });
    if (s.length > 1000000) {
      await reader.cancel();
      throw Error("Unavailable");
    }
  }
  return JSON.parse(s + decoder.decode());
}
export function ipinfo(d: any) {
  const out: Evidence = {};
  for (const key of [
    "country",
    "country_code",
    "continent",
    "continent_code",
    "asn",
    "as_name",
    "as_domain",
    "region",
    "city",
    "hostname",
    "anycast",
    "loc",
    "postal",
    "timezone",
    "accuracy_radius",
    "org",
    "network",
    "isp",
    "hosting",
    "vpn",
    "proxy",
    "tor",
    "alternate_locations",
  ]) {
    if (d[key] != null)
      out[key.replaceAll("_", " ")] =
        typeof d[key] === "object" ? JSON.stringify(d[key]) : String(d[key]);
  }
  if (/^[A-Z]{2}$/.test(d.country_code))
    out.Flag = String.fromCodePoint(
      ...Array.from(String(d.country_code), (x) => 127397 + x.charCodeAt(0)),
    );
  if (d.anycast === true)
    out.Anycast = "Confirmed. One address may serve multiple locations.";
  return out;
}
export function registration(d: any) {
  const out: Evidence = {};
  for (const e of d.events || [])
    if (
      ["registration", "expiration", "last changed"].includes(e.eventAction)
    ) {
      out[e.eventAction] = e.eventDate;
      if (
        e.eventAction === "registration" &&
        Date.parse(e.eventDate) <= Date.now()
      )
        out["Age (days)"] = String(
          Math.floor((Date.now() - Date.parse(e.eventDate)) / 86400000),
        );
    }
  for (const e of d.entities || []) {
    for (const role of ["registrar", "registrant"])
      if (e.roles?.includes(role)) {
        const card = e.vcardArray?.[1] || [];
        const name = card.find((x: any) => x[0] === "fn")?.[3] || e.handle;
        if (name) out[role] = String(name);
        const country = card.find((x: any) => x[0] === "adr")?.[3]?.[6];
        if (country) out[role + " country"] = String(country);
      }
  }
  if (d.status) out.Status = d.status.join(", ");
  if (d.nameservers)
    out.Nameservers = d.nameservers.map((x: any) => x.ldhName).join(", ");
  if (d.secureDNS?.delegationSigned != null)
    out.DNSSEC = String(d.secureDNS.delegationSigned);
  return out;
}
export function plan(row: Row, c: Config, token: string, full = false) {
  const plans: Plan[] = [];
  if (["Email", "Invalid"].includes(row.type)) return plans;
  const host = row.host ? classify(row.host) : row,
    v = host.value;
  const report = (
    name: string,
    link?: string,
    status = "Report link only · inline unavailable",
  ) => plans.push({ name, link, status });
  if (row.type === "SHA-512") {
    report("VirusTotal", undefined, "Unsupported SHA-512");
    return plans;
  }
  if (/^(SHA|MD5)/.test(row.type)) {
    report("VirusTotal · file", vt + "file/" + v);
    return plans;
  }
  if (
    host.type === "Domain" &&
    /(^|\.)(?:[a-z\d_-]*(?:password|apikey|secret|access-token|sessionid)[a-z\d_-]*)(\.|$)/i.test(
      v,
    )
  ) {
    report("External reports", undefined, "Ineligible name");
    return plans;
  }
  if (
    (v.match(/(?:\d{1,3}\.){3}\d{1,3}/g) || []).some(
      (a) => classify(a).scope !== "Public",
    ) ||
    host.scope !== "Public" ||
    host.type === "Email" ||
    host.issue === "Possible filename" ||
    /(^|\.)(?:internal|intranet|private|localhost|corp|local|lan|secret|token|vpn-internal)(\.|$)|[a-z\d_-]{32}/i.test(
      v,
    )
  ) {
    report("External reports", undefined, "Ineligible address or name");
    return plans;
  }
  if (row.type === "URL" && full)
    report(
      "VirusTotal · URL",
      sensitive(row.value) ? undefined : vt + "home/search",
      sensitive(row.value)
        ? "Sensitive URL held locally"
        : "Manual URL search only · existing report unavailable",
    );
  if (host.type.startsWith("IP")) {
    report("VirusTotal", vt + "ip-address/" + v);
    const link = "https://ipinfo.io/" + v;
    plans.push({
      name: "IPinfo Lite",
      link,
      status: !c.lite
        ? "Disabled"
        : !token
          ? "Token required in Settings"
          : "Loading",
      get:
        c.lite && token
          ? async (signal) =>
              ipinfo(
                await read("https://api.ipinfo.io/lite/" + v, signal, token),
              )
          : undefined,
    });
    report("AbuseIPDB", "https://www.abuseipdb.com/check/" + v);
  } else if (host.type === "Domain") {
    const d = parse(v),
      apex = d.domain!;
    report("VirusTotal · domain", vt + "domain/" + v);
    const base = registries[d.publicSuffix!],
      url = base && base + "domain/" + apex;
    plans.push({
      name: "Registry RDAP",
      link: url || "https://lookup.icann.org/en/lookup?name=" + apex,
      status: !c.rdap ? "Disabled" : url ? "Loading" : "Use ICANN Lookup",
      get:
        c.rdap && url
          ? async (signal) => registration(await read(url, signal))
          : undefined,
    });
    const root = "https://dns.google/resolve?name=" + v + "&type=";
    plans.push({
      name: "Google Public DNS",
      link: root + "A",
      status: c.dns ? "Loading" : "Disabled",
      get: c.dns
        ? async (signal) => {
            const records: Evidence = {};
            const result = await Promise.allSettled(
              ["A", "AAAA", "MX", "TXT", "CNAME"].map(async (type) => {
                const d = await read(root + type, signal);
                if (d.Status !== 0 && d.Status !== 3)
                  throw Error("Unavailable");
                const values = (d.Answer || [])
                  .filter(
                    (x: any) =>
                      x.type ===
                      (
                        { A: 1, AAAA: 28, MX: 15, TXT: 16, CNAME: 5 } as Record<
                          string,
                          number
                        >
                      )[type],
                  )
                  .map((x: any) => x.data);
                if (values.length) records[type] = values.join("\n");
              }),
            );
            const failed = result.filter((x) => x.status === "rejected");
            if (failed.length === 5) throw failed[0].reason;
            if (failed.length)
              records["Incomplete response"] =
                failed.length + " record types unavailable";
            return records;
          }
        : undefined,
    });
  }
  return plans;
}
export async function lookup(
  p: Plan,
  controller: AbortController,
): Promise<Card> {
  const { name, link } = p;
  const timeout = AbortSignal.timeout(10000);
  try {
    const data = await p.get!(AbortSignal.any([controller.signal, timeout]));
    return {
      name,
      link,
      data,
      time: new Date().toISOString(),
      status: Object.keys(data).length ? "Retrieved" : "No records",
    };
  } catch (e) {
    const msg = (e as Error).message;
    return {
      name,
      link,
      time: new Date().toISOString(),
      status: timeout.aborted
        ? "Timeout"
        : ["Authentication failed", "Quota exceeded", "No report"].includes(msg)
          ? msg
          : "Unavailable",
    };
  }
}
export function summary(row: Row, cards: Card[]) {
  const countries = cards.flatMap((x) =>
    x.data?.country ? [x.data.country] : [],
  );
  return [
    defang(row.value) + " · " + row.type + " " + row.scope,
    ...cards.map(
      (x) =>
        x.name +
        " — " +
        x.status +
        " " +
        Object.entries(x.data || {})
          .filter(([key]) =>
            [
              "country",
              "asn",
              "as name",
              "registrar",
              "registration",
              "A",
              "AAAA",
            ].includes(key),
          )
          .map(([k, v]) => k + " " + v.slice(0, 90))
          .join(", "),
    ),
    new Set(countries).size > 1
      ? "Sources disagree on country. Location uncertain."
      : "",
    "Reputation unknown.",
  ]
    .filter(Boolean)
    .join("\n");
}
export function csv(rows: string[][]) {
  return rows
    .map((row) =>
      row
        .map(
          (x) =>
            '"' +
            (/^[\s\p{Cf}]*[=+\-@＝＋－＠]|^[\t\r\n]/u.test(x) ? "'" : "") +
            x.replaceAll('"', '""') +
            '"',
        )
        .join(","),
    )
    .join("\r\n");
}
