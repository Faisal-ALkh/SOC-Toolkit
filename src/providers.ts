import { analyzeUrl, type LookupTarget } from "./urlAnalysis";
import { publicHost, urlScope } from "../backend/url-policy.mjs";
import { geoInfo, reverseName, feedUrl, feedResult } from "./ipEvidence";
import { snapshotUrl, snapshotResult } from "./reputation";
import { ipinfoLookup, liveIpinfo } from "./ipinfo";
import { domainEvidence } from "./domains";
import { hashEvidence } from "./hashes";
import { observation } from "./observations";
import { network } from "./network";
import { parse } from "tldts";
import { classify, type Row } from "./ioc";
import { emailLocal, emailDns, disposableEmail } from "./email";
import { mailHistory } from "./mailHistory";
import { localMailbox, mailboxAddress } from "./mailbox";
import { md5 } from "@noble/hashes/legacy.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import type { Config } from "./config";
export type Evidence = Record<string, string>;
export type Card = {
  name: string;
  status: string;
  link?: string;
  time?: string;
  target?: LookupTarget;
  data?: Evidence;
};
export type Plan = Card & { get?: (signal: AbortSignal) => Promise<Evidence> };
const vt = "https://www.virustotal.com/gui/";
const registries: Record<string, string> = {
  com: "https://rdap.verisign.com/com/v1/",
  net: "https://rdap.verisign.com/net/v1/",
  org: "https://rdap.publicinterestregistry.org/rdap/",
  network: "https://rdap.identitydigital.services/rdap/",
};
export function defang(v: string) {
  return v.replace(/^http/, "hxxp").replaceAll(".", "[.]");
}
export function sensitive(v: string) {
  return urlScope(v).kind !== "Full URL";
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
      const { scope, warnings } = analyzeUrl(row);
      data["URL scope"] = scope.kind;
      if (warnings.length) data["URL observations"] = warnings.join("\n");
      data.Scheme = u.protocol;
      data.Hostname = u.hostname;
      data.Port =
        row.value.match(/^https?:\/\/[^/?#]*:(\d+)(?:[/?#]|$)/i)?.[1] ||
        "Default";
      if (scope.kind !== "Full URL") {
        data["Path and parameters"] = "Hidden · review Original value locally";
        return data;
      }
      Object.assign(data, {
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
async function readText(url: string, signal: AbortSignal) {
  const shared = url === feedUrl || url === snapshotUrl;
  const r = await fetch(url, {
    signal,
    credentials: "omit",
    referrerPolicy: "no-referrer",
    cache: shared ? "no-cache" : "no-store",
    redirect: "error",
    mode: shared ? "same-origin" : "cors",
  });
  return readResponse(r, shared ? 16000000 : 1000000);
}
async function readResponse(r: Response, maxLength: number) {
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
  if (!r.body) return "";
  const reader = r.body.getReader(),
    decoder = new TextDecoder();
  let s = "";
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    s += decoder.decode(value, { stream: true });
    if (s.length > maxLength) {
      await reader.cancel();
      throw Error("Unavailable");
    }
  }
  return s + decoder.decode();
}
async function workerRequest(
  endpoint: "ipinfo" | "reputation" | "circl" | "forum-spam",
  body: string,
  signal: AbortSignal,
): Promise<unknown> {
  signal.throwIfAborted();
  const response = await fetch(
    "https://soc-toolkit-backend.faisal-alkherayef.workers.dev/v1/" + endpoint,
    {
      method: "POST",
      headers: { "Content-Type": "text/plain" },
      body,
      signal,
      mode: "cors",
      credentials: "omit",
      referrerPolicy: "no-referrer",
      cache: "no-store",
      redirect: "error",
    },
  );
  if (
    endpoint === "forum-spam" &&
    response.status !== 200 &&
    response.status !== 429
  )
    throw Error("Unavailable");
  const text = await readResponse(
    response,
    endpoint === "reputation" ? 65536 : 4096,
  );
  signal.throwIfAborted();
  return JSON.parse(text);
}
// Only the exact-address digest required by the provider crosses this boundary.
// It is a lookup identifier, not confidential or anonymous.
async function forumEvidence(
  email: string,
  signal: AbortSignal,
): Promise<Evidence> {
  const address = mailboxAddress(email);
  if (!address) throw Error("Unavailable");
  const digest = bytesToHex(md5(new TextEncoder().encode(address)));
  const result = await workerRequest("forum-spam", digest, signal);
  if (!result || typeof result !== "object") throw Error("Unavailable");
  const { reported, count, lastSeen } = result as Record<string, unknown>;
  if (
    typeof count !== "number" ||
    !Number.isSafeInteger(count) ||
    count < 0 ||
    reported !== count > 0
  )
    throw Error("Unavailable");
  const out: Evidence = {
    Lookup: reported ? "Reported" : "No reports",
    "Match scope": "Exact email address · forum and blog spam",
    Reports: String(count),
  };
  if (
    reported &&
    typeof lastSeen === "string" &&
    /^\d{4}-\d\d-\d\d$/.test(lastSeen) &&
    Date.parse(lastSeen) <= Date.now() &&
    new Date(lastSeen).toISOString().slice(0, 10) === lastSeen
  )
    out["Last seen"] = lastSeen;
  return out;
}
async function ipinfoEvidence(
  ip: string,
  c: Config,
  signal: AbortSignal,
): Promise<Evidence> {
  signal.throwIfAborted();
  if (c.ipinfoLive) {
    const deadline = AbortSignal.timeout(4000);
    try {
      const data = await workerRequest(
        "ipinfo",
        ip,
        AbortSignal.any([signal, deadline]),
      );
      return liveIpinfo(data, ip);
    } catch (error) {
      signal.throwIfAborted();
      if (!c.ipinfo) throw error;
    }
  }
  const data = await ipinfoLookup(ip, signal);
  if (data.dataset)
    data.Lookup = c.ipinfoLive
      ? "Local ranges · live unavailable"
      : "Local ranges";
  return data;
}
function organization(raw: unknown) {
  if (
    typeof raw !== "string" ||
    raw.length > 180 ||
    /[\p{Cc}\p{Cf}<>@]|:\/\/|token|password|api[_ -]?key|bearer\s/iu.test(raw)
  )
    return "";
  const name = raw.trim();
  return /redact|withheld|not disclosed|data protected|^(?:n\/a|none|null|unknown|ORG-[A-Z0-9-]+|[a-f0-9-]{12,})$/i.test(
    name,
  )
    ? ""
    : name;
}
export function ipAssociations(d: Record<string, unknown>): Evidence {
  const info: Evidence = {};
  const company = organization(d.organization);
  if (company) info["Registered organization"] = company;
  const cn = d.certificate;
  if (
    typeof cn === "string" &&
    cn.length <= 180 &&
    /^(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(
      cn,
    )
  ) {
    const name = cn.toLowerCase().replace(/^\*\./, "");
    const parsed = parse(name);
    if (parsed.isIcann && parsed.domain) {
      info["Certificate domain"] = name;
      info["Certificate CN"] = cn.toLowerCase();
      if (
        typeof d.observed === "number" &&
        Number.isSafeInteger(d.observed) &&
        d.observed > 0 &&
        d.observed <= Date.now() / 1000 + 300
      )
        info["Certificate observed"] = new Date(d.observed * 1000)
          .toISOString()
          .slice(0, 10);
    }
  }
  return info;
}
export function signatureState(status: string, evidence: boolean) {
  if (/^(unsigned|not signed|unsigned file)$/i.test(status))
    return "Explicitly unsigned";
  if (
    /invalid|revoked|expired|not (?:time )?valid|bad signature|digest mismatch/i.test(
      status,
    )
  )
    return "Invalid";
  if (/^(valid|verified|signed file,?\s+valid signature)$/i.test(status))
    return "Verified by provider";
  if (/^signed$/i.test(status)) return "Signed";
  return evidence || /unverified|not verified/i.test(status)
    ? "Present but unverified"
    : "Unknown";
}

function metadataText(x: unknown) {
  return typeof x === "string" &&
    x.length <= 255 &&
    !/[\p{Cc}\p{Cf}<>]|:\/\/|(?:token|password|api[_ -]?key)\s*[:=]|bearer\s/iu.test(
      x,
    )
    ? x.trim()
    : "";
}
async function circlEvidence(row: Row, signal: AbortSignal): Promise<Evidence> {
  const type = row.type,
    value = row.value.toLowerCase();
  const data = await workerRequest(
    "circl",
    JSON.stringify({ type, value }),
    signal,
  );
  const record = (x: unknown): Record<string, unknown> =>
    x && typeof x === "object" && !Array.isArray(x)
      ? (x as Record<string, unknown>)
      : {};
  const d = record(data);
  const digest = d[type];
  if (typeof digest !== "string" || digest.toLowerCase() !== value)
    throw Error("Unavailable");
  const product = record(d.ProductCode),
    os = record(d.OpSystemCode);
  const text = (x: unknown) => {
    const s = metadataText(x);
    return /^(?:TBD|none|null|unknown|n\/a)$/i.test(s) ? "" : s;
  };
  const out: Evidence = { Lookup: "Match" };
  const file = text(d.FileName).split(/[\\/]/).pop();
  if (file && file !== "." && file !== "..") out["File name"] = file;
  const fields = {
    Product: text(product.ProductName),
    Version: text(product.ProductVersion) || text(d.PackageVersion),
    Package: text(d.PackageName),
    Publisher: text(product.MfgName) || text(d.Publisher),
    "Operating system": [text(os.OpSystemName), text(os.OpSystemVersion)]
      .filter(Boolean)
      .join(" "),
    Source: text(d.source) || text(d.db),
  };
  for (const [key, field] of Object.entries(fields))
    if (field) out[key] = field;
  const number = (x: unknown) =>
    typeof x === "string" && /^\d{1,16}$/.test(x) ? Number(x) : x;
  const size = number(d.FileSize),
    trust = number(d["hashlookup:trust"]);
  if (typeof size === "number" && Number.isSafeInteger(size) && size >= 0)
    out["File size"] = size + " bytes";
  if (typeof trust === "number" && trust >= 0 && trust <= 100)
    out["Trust score"] = trust + "/100";
  return out;
}
function metadata(d: Record<string, unknown>, type: string): Evidence {
  if (type.startsWith("IP")) return ipAssociations(d);
  if (type === "URL")
    return typeof d.id === "string" && /^[a-f0-9]{64}$/.test(d.id)
      ? { "Report ID": d.id }
      : {};
  const value = metadataText;
  const list = (x: unknown) =>
    Array.isArray(x)
      ? [...new Set(x.slice(0, 100).map(value).filter(Boolean))]
      : [];
  const out: Evidence = {};
  if (type === "Domain") {
    Object.assign(out, ipAssociations(d));
    if (
      typeof d.created === "number" &&
      Number.isSafeInteger(d.created) &&
      d.created > 0 &&
      d.created <= Date.now() / 1000
    ) {
      out.registration = new Date(d.created * 1000).toISOString();
      out["Age (days)"] = String(
        Math.floor((Date.now() - d.created * 1000) / 86400000),
      );
    }
    for (const [k, label] of [
      ["issuer", "Certificate issuer"],
      ["subjectOrg", "Certificate organization"],
      ["validFrom", "Valid from"],
      ["validTo", "Valid until"],
    ]) {
      const field = value(d[k]);
      if (field) out[label] = field;
    }
    const ips = list(d.ips).filter(
      (x) => /^[a-f0-9:.]+$/i.test(x) && classify(x).type.startsWith("IP"),
    );
    if (ips.length) out["Observed IPs"] = ips.join("\n");
    return out;
  }
  const names = list(d.names).filter((n) => !/[\\/]/.test(n));
  const name = value(d.name) || names[0];
  const other = names.filter((n) => n !== name);
  if (name) out["File name"] = name;
  if (other.length) out["Other names"] = other.join("\n");
  for (const [k, label] of [
    ["company", "Company"],
    ["product", "Product"],
    ["copyright", "Copyright"],
    ["signedDate", "Date signed"],
    ["signerStatus", "Signer certificate"],
    ["verified", "Verification result"],
  ]) {
    const field = value(d[k]);
    if (field) out[label] = field;
  }
  const signers = list(d.signers),
    counters = list(d.counterSigners);
  if (signers.length) out.Signers = signers.join("\n");
  if (counters.length) out["Counter signers"] = counters.join("\n");
  out["Digital signature"] = signatureState(
    value(d.verified),
    Boolean(signers.length || counters.length || out["Date signed"]),
  );
  return out;
}
function liveEvidence(
  response: unknown,
  provider: "vt" | "abuse",
  scope: string,
  type: string,
): Evidence {
  const unavailable = () => {
    throw Error("Unavailable");
  };
  if (!response || typeof response !== "object") return unavailable();
  const result = (response as Record<string, unknown>)[provider];
  if (!result || typeof result !== "object" || Array.isArray(result))
    return unavailable();
  const d = result as Record<string, unknown>;
  if (d.status === "unauthorized") throw Error("Authentication failed");
  if (d.status === "limited") throw Error("Quota exceeded");
  if (d.status === "unknown") throw Error("No report");
  if (provider === "vt" && d.status === "incomplete")
    return {
      "Match scope": scope,
      "Engine results": "No usable engine results",
      ...metadata(d, type),
    };
  if (d.status !== "ok") return unavailable();
  const count = (key: string, max = Number.MAX_SAFE_INTEGER) => {
    const x = d[key];
    if (typeof x !== "number" || !Number.isSafeInteger(x) || x < 0 || x > max)
      return unavailable();
    return x;
  };
  if (provider === "abuse") {
    if (d.days !== 90) return unavailable();
    return {
      "Match scope": scope,
      "Abuse confidence": count("score", 100) + "/100",
      Reports: String(count("reports")),
      "Report window": "90 days",
    };
  }
  const total = count("total", 10000),
    malicious = count("malicious"),
    suspicious = count("suspicious");
  if (!total || malicious + suspicious > total) return unavailable();
  const data: Evidence = {
    "Match scope": scope,
    "Malicious engines": malicious + " / " + total,
    "Suspicious engines": suspicious + " / " + total,
    ...metadata(d, type),
  };
  if (d.vendors && typeof d.vendors === "object") {
    for (const key of ["malicious", "suspicious"] as const) {
      const values = (d.vendors as Record<string, unknown>)[key];
      if (!Array.isArray(values)) continue;
      const names = values
        .slice(0, Math.min(256, key === "malicious" ? malicious : suspicious))
        .filter(
          (v): v is string =>
            typeof v === "string" &&
            v.length <= 100 &&
            !/[\p{Cc}\p{Cf}<>]/u.test(v),
        );
      if (names.length)
        data[key + " vendors"] = [...new Set(names)].sort().join("\n");
    }
  }
  const date = d.date == null ? 0 : count("date", 253402300799);
  if (date) data["Last analysis"] = new Date(date * 1000).toISOString();
  return data;
}
// Scope this short-lived cache to one mounted tool. Never store private inputs,
// provider failures or previously unknown URLs. Clear on reset or source changes.
export type UrlCache = Map<string, { expires: number; data: Evidence }>;
function urlReports(row: Row, cache?: UrlCache): Plan[] {
  const { targets } = analyzeUrl(row);
  // For a URL with an IP authority, liveChecks shares one VT + AbuseIPDB request.
  return targets
    .filter((t) => !(t.value === row.host && t.type.startsWith("IP")))
    .map((target) => {
      const { label, type, value } = target;
      const main = value === row.host;
      return {
        name: main ? "VirusTotal · live" : "VirusTotal · " + label,
        target,
        status: "Loading",
        link:
          type === "URL"
            ? undefined
            : vt + (type === "Domain" ? "domain/" : "ip-address/") + value,
        get: async (signal) => {
          const cached = cache?.get(value);
          if (cached && cached.expires > Date.now())
            return { ...cached.data, "Match scope": label };
          const result = await workerRequest(
            "reputation",
            JSON.stringify({ type, value, vt: true, abuse: false }),
            signal,
          );
          signal.throwIfAborted();
          const data = liveEvidence(result, "vt", label, type);
          if (cache && data["Malicious engines"]) {
            if (cache.size >= 50) cache.delete(cache.keys().next().value!);
            cache.set(value, { expires: Date.now() + 120000, data });
          }
          return data;
        },
      };
    });
}
function liveChecks(host: Row, c: Config, url: boolean): Plan[] {
  const { type, value } = host;
  const vt = c.vtLive;
  const abuse = c.abuseLive && (type === "IPv4" || type === "IPv6");
  const plans: Plan[] = [];
  // Both cards share this analysis's request. Each reads only its own fields.
  let pending: Promise<unknown> | undefined;
  function add(provider: "vt" | "abuse", name: string) {
    plans.push({
      name,
      status: "Loading",
      get: async (signal) => {
        const result = await (pending ??= workerRequest(
          "reputation",
          JSON.stringify({ type, value, vt, abuse }),
          signal,
        ));
        signal.throwIfAborted();
        return liveEvidence(
          result,
          provider,
          url ? "URL host only" : type,
          type,
        );
      },
    });
  }
  if (vt) add("vt", "VirusTotal · live");
  if (abuse) add("abuse", "AbuseIPDB · live");
  return plans;
}
async function read(url: string, signal: AbortSignal) {
  const text = await readText(url, signal);
  return text ? JSON.parse(text) : {};
}
export function certificateRecords(name: string, input: unknown): Evidence {
  if (!Array.isArray(input) || input.length > 500) throw Error("Unavailable");
  if (!input.length) return { Lookup: "No unexpired records returned" };
  const certs = new Map<string, string>();
  for (const cert of input) {
    if (
      !Array.isArray(cert?.dns_names) ||
      !cert.dns_names.some(
        (host: unknown) =>
          typeof host === "string" && host.toLowerCase() === name,
      )
    )
      continue;
    const start = Date.parse(cert.not_before),
      end = Date.parse(cert.not_after);
    const issuer = cert.issuer?.friendly_name;
    if (
      !Number.isFinite(start) ||
      !(end > start) ||
      typeof issuer !== "string" ||
      !issuer ||
      issuer.length > 120 ||
      /[\p{Cc}\p{Cf}<>@]/u.test(issuer) ||
      !/^\d{1,24}$/.test(cert.id)
    )
      continue;
    certs.set(
      cert.id,
      new Date(start).toISOString().slice(0, 10) +
        " to " +
        new Date(end).toISOString().slice(0, 10) +
        " · " +
        issuer,
    );
  }
  if (!certs.size) throw Error("Unavailable");
  const dates = [...certs.values()].sort().reverse();
  return {
    Lookup: "Certificate records available",
    "Validity periods": dates.slice(0, 4).join("\n"),
    Coverage:
      "Up to four recent unexpired records from Cert Spotter’s first page. Certificates do not authenticate email.",
  };
}
export function registration(d: any) {
  const out: Evidence = {};
  for (const e of d.events || [])
    if (
      ["registration", "expiration", "last changed"].includes(e?.eventAction) &&
      typeof e.eventDate === "string" &&
      Number.isFinite(Date.parse(e.eventDate)) &&
      (e.eventAction !== "registration" ||
        Date.parse(e.eventDate) <= Date.now())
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
        if (role === "registrant") {
          const org = card.find((x: any) => x?.[0] === "org")?.[3];
          const label = organization(Array.isArray(org) ? org[0] : org);
          if (label) out.registrantOrg = label;
        }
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
export function eligible(row: Row) {
  const host = row.host ? classify(row.host) : row;
  if (
    row.type === "Invalid" ||
    (row.type === "Email" && host.type !== "Domain") ||
    host.scope !== "Public" ||
    host.issue === "Possible filename"
  )
    return false;
  if (row.type === "URL" && !publicHost(host.value)) return false;
  if (row.type === "URL" && sensitive(row.value) && host.type !== "Domain")
    return false;
  if (host.type.startsWith("IP")) return true;
  const v = host.value;
  if (
    (v.match(/(?:\d{1,3}\.){3}\d{1,3}/g) || []).some(
      (a) => classify(a).scope !== "Public",
    )
  )
    return false;
  return (
    host.type === "Domain" &&
    !v
      .split(".")
      .some(
        (label) =>
          /^(?:internal|intranet|private|localhost|corp|local|lan|vpn-internal)(?:-|$)|password|apikey|secret|access-token|sessionid|^(?:token|session|key|auth|bearer|api-key|jwt|pass|credential)(?:-|$)/i.test(
            label,
          ) ||
          label.length >= 32 ||
          (label.length >= 18 && /\d/.test(label) && /[a-z]/i.test(label)),
      )
  );
}
export function plan(row: Row, c: Config, cache?: UrlCache) {
  const plans: Plan[] = [];
  if (row.type === "Invalid") return plans;
  const email = row.type === "Email";
  const host = row.host ? classify(row.host) : row,
    v = host.value;
  const report = (
    name: string,
    link?: string,
    status = "External report only",
  ) => plans.push({ name, link, status });
  function check(name: string, link: string, get: NonNullable<Plan["get"]>) {
    plans.push({ name, link, get, status: "Loading" });
  }
  const tweet = (kind: "url" | "domain" | "file", key: string) =>
    check(
      "TweetFeed · " + (kind === "url" ? "URL" : kind),
      "https://github.com/0xDanielLopez/TweetFeed",
      (signal) => observation(kind, key, signal),
    );
  if (row.type === "SHA-512") {
    report("VirusTotal", undefined, "Unsupported SHA-512");
    return plans;
  }
  if (["MD5", "SHA-1", "SHA-256"].includes(row.type)) {
    report("VirusTotal · file", vt + "file/" + v);
    if (c.hashLists) {
      check("ESET Research", "https://github.com/eset/malware-ioc", (signal) =>
        hashEvidence(v, signal),
      );
      if (row.type !== "SHA-1") tweet("file", v);
    }
    if (c.circlLive)
      check(
        "CIRCL hashlookup",
        "https://www.circl.lu/services/hashlookup/",
        (signal) => circlEvidence(row, signal),
      );
    return plans.concat(liveChecks(host, c, false));
  }
  if (!eligible(row)) {
    report("Local inspection", undefined, "Ineligible address or name");
    return plans;
  }
  if (row.type === "URL") {
    if (c.urlLists) {
      check(
        "Phishing.Database",
        "https://github.com/Phishing-Database/Phishing.Database",
        (signal) => observation("phishing", row.value, signal),
      );
      tweet("url", row.value);
    }
    if (c.vtLive) plans.push(...urlReports(row, cache));
    else if (!sensitive(row.value))
      report("VirusTotal · URL", vt + "home/search", "Manual URL search only");
  }
  if (host.type.startsWith("IP")) {
    report("VirusTotal", vt + "ip-address/" + v);
    report("IPinfo · report", "https://ipinfo.io/" + v);
    report("AbuseIPDB", "https://www.abuseipdb.com/check/" + v);
    if (c.geo) {
      const url = "https://get.geojs.io/v1/ip/geo/" + v + ".json";
      plans.push({
        name: "GeoJS",
        link: url,
        status: "Loading",
        get: async (signal) => geoInfo(await read(url, signal), v),
      });
    }
    if (c.database)
      plans.push({
        name: "DB-IP Lite",
        link: "https://db-ip.com/",
        status: "Loading",
        get: (signal) => network(v, signal),
      });
    if (c.ipinfoLive || c.ipinfo)
      plans.push({
        name: "IPinfo",
        link: "https://ipinfo.io/",
        status: "Loading",
        get: (signal) => ipinfoEvidence(v, c, signal),
      });
    if (c.ipsum && host.type === "IPv4") {
      plans.push({
        name: "IPsum",
        link: "https://github.com/stamparm/ipsum",
        status: "Loading",
        get: async (signal) => feedResult(await readText(feedUrl, signal), v),
      });
      let shared: Promise<unknown> | undefined;
      for (const [name, link] of [
        ["CINS Army", "https://cinsscore.com/"],
        ["Feodo Tracker", "https://feodotracker.abuse.ch/blocklist/"],
      ] as const)
        plans.push({
          name,
          link,
          status: "Loading",
          get: async (signal) => {
            const snapshot = await (shared ??= read(snapshotUrl, signal));
            signal.throwIfAborted();
            return snapshotResult(name, snapshot, v);
          },
        });
    }
    if (c.dns) {
      const url =
        "https://dns.google/resolve?name=" + reverseName(v) + "&type=PTR";
      plans.push({
        name: "Reverse DNS",
        link: url,
        status: "Loading",
        get: async (signal) => {
          const d = await read(url, signal);
          if (![0, 3].includes(d.Status)) throw Error("Unavailable");
          const names = (d.Answer || [])
            .filter((x: any) => x.type === 12 && typeof x.data === "string")
            .map((x: any) => x.data.replace(/\.$/, ""));
          const evidence: Evidence = {};
          if (names.length) evidence.hostname = names.join(", ");
          return evidence;
        },
      });
    }
  } else if (host.type === "Domain") {
    const d = parse(v),
      apex = d.domain!;
    if (email) {
      const original = row.origins[0]?.original.split(/\[@\]|@/).pop() || v;
      plans.push({
        name: "Sender domain",
        status: "Loading",
        get: async () => emailLocal(v, original, row.value.split("@")[0]),
      });
      if (c.urlLists)
        check(
          "URL history",
          "https://github.com/Phishing-Database/Phishing.Database",
          (signal) => mailHistory(v, signal),
        );
      if (c.mailboxList)
        check(
          "Sefinek",
          "https://github.com/sefinek/Blacklisted-Emails",
          (signal) => localMailbox(row.value, signal),
        );
      if (c.forumSpam)
        check("Stop Forum Spam", "https://www.stopforumspam.com/", (signal) =>
          forumEvidence(row.value, signal),
        );
      if (c.certs) {
        const ct =
          "https://api.certspotter.com/v1/issuances?domain=" +
          encodeURIComponent(v) +
          "&expand=dns_names&expand=issuer";
        check("Cert Spotter", ct, async (signal) =>
          certificateRecords(v, await read(ct, signal)),
        );
      }
      if (c.disposable)
        check(
          "Disposable Email Domains",
          "https://github.com/disposable/disposable-email-domains",
          (signal) => disposableEmail(v, signal),
        );
    }
    report("VirusTotal · domain", vt + "domain/" + v);
    if (c.domainLists) {
      check(
        "HaGeZi TIF Mini",
        "https://github.com/hagezi/dns-blocklists",
        (signal) => domainEvidence(v, signal),
      );
      tweet("domain", v);
    }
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
    let dns: Promise<Evidence> | undefined;
    function resolve(signal: AbortSignal) {
      if (email) return (dns ??= emailDns(v, signal, read));
      return (dns ??= (async () => {
        const records: Evidence = {};
        const result = await Promise.allSettled(
          ["A", "AAAA", "MX", "TXT", "CNAME"].map(async (type) => {
            const d = await read(root + type, signal);
            if (d.Status === 3) return;
            if (d.Status !== 0) throw Error("Unavailable");
            const values = (d.Answer || [])
              .filter(
                (x: any) =>
                  typeof x?.data === "string" &&
                  !/[\r\n]/.test(x.data) &&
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
      })());
    }
    plans.push({
      name: "Google Public DNS",
      link: root + "A",
      status: c.dns ? "Loading" : "Disabled",
      get: c.dns ? resolve : undefined,
    });
    async function publicAddress(signal: AbortSignal) {
      const records = await resolve(signal);
      signal.throwIfAborted();
      for (const type of ["A", "AAAA"]) {
        for (const value of records[type]?.split("\n") || []) {
          if (!/^[a-f0-9:.]{2,45}$/i.test(value)) continue;
          const address = classify(value);
          if (
            address.type !== (type === "A" ? "IPv4" : "IPv6") ||
            (type === "A" && address.value !== value) ||
            !eligible(address)
          )
            continue;
          return address;
        }
      }
      if (records.A === "Unavailable" || records.AAAA === "Unavailable")
        throw Error("Unavailable");
    }
    if (c.dns && (c.ipinfoLive || c.ipinfo)) {
      check(
        "Host network · IPinfo",
        "https://ipinfo.io/",
        async (signal): Promise<Evidence> => {
          const address = await publicAddress(signal);
          if (!address)
            return email ? { Lookup: "Skipped · no public domain IP" } : {};
          const data = await ipinfoEvidence(address.value, c, signal);
          return Object.keys(data).length
            ? { ...data, address: address.value }
            : {};
        },
      );
    }
    if (email && c.dns && c.abuseLive) {
      check(
        "Host IP · AbuseIPDB",
        "https://www.abuseipdb.com/",
        async (signal): Promise<Evidence> => {
          const address = await publicAddress(signal);
          if (!address) return { Lookup: "Skipped · no public domain IP" };
          signal.throwIfAborted();
          const data = await liveChecks(
            address,
            { ...c, vtLive: false },
            false,
          )[0].get!(signal);
          return { ...data, address: address.value };
        },
      );
    }
  }
  if (row.type === "URL" && host.type === "Domain") return plans;
  const hostPlans = liveChecks(host, c, row.type === "URL");
  if (row.type === "URL") {
    const primary = hostPlans.find((p) => p.name === "VirusTotal · live");
    if (primary) {
      primary.target = { label: "IP", type: host.type, value: host.value };
      primary.link = vt + "ip-address/" + v;
    }
  }
  return plans.concat(hostPlans);
}
export async function lookup(
  p: Plan,
  controller: AbortController,
): Promise<Card> {
  const { name, link, target } = p;
  const timeout = AbortSignal.timeout(
    [
      "DB-IP Lite",
      "IPinfo",
      "Host network · IPinfo",
      "IPsum",
      "CINS Army",
      "Feodo Tracker",
      "HaGeZi TIF Mini",
      "ESET Research",
      "Phishing.Database",
      "URL history",
    ].includes(name) || name.startsWith("TweetFeed")
      ? 30000
      : 10000,
  );
  try {
    const data = await p.get!(AbortSignal.any([controller.signal, timeout]));
    return {
      name,
      target,
      link: data["Report ID"]
        ? vt + "url/" + data["Report ID"]
        : data.address && name === "Host IP · AbuseIPDB"
          ? "https://www.abuseipdb.com/check/" + data.address
          : data.address && name === "Host network · IPinfo"
            ? "https://ipinfo.io/" + data.address
            : link,
      data,
      time: new Date().toISOString(),
      status:
        data["List check"] ||
        data.Lookup ||
        (Object.keys(data).length ? "Retrieved" : "No records"),
    };
  } catch (e) {
    const msg = (e as Error).message;
    return {
      name,
      target,
      link,
      time: new Date().toISOString(),
      status:
        timeout.aborted || (e as Error).name === "TimeoutError"
          ? "Timeout"
          : name === "CIRCL hashlookup" && msg === "No report"
            ? "No match"
            : ["Authentication failed", "Quota exceeded", "No report"].includes(
                  msg,
                )
              ? msg
              : "Unavailable",
    };
  }
}
// Compare like fields. A country name alone cannot contradict a code alone.
export function sameCountry(a: Evidence, b: Evidence) {
  for (const key of ["country code", "country"]) {
    if (a[key] && b[key]) return a[key].toUpperCase() === b[key].toUpperCase();
  }
  return undefined;
}

export function additionalFileFacts(record: Evidence, vt?: Evidence): Evidence {
  const normalize = (s: string) =>
    s.normalize("NFKC").trim().replace(/\s+/g, " ").toLowerCase();
  const seen = new Set(
    Object.values(vt || {})
      .flatMap((v) => v.split("\n"))
      .map(normalize),
  );
  const extra: Evidence = {};
  for (const [k, v] of Object.entries(record)) {
    if (k === "Lookup" || !v) continue;
    const key = normalize(v);
    if (seen.has(key)) continue;
    seen.add(key);
    extra[k] = v;
  }
  return extra;
}
export function summary(row: Row, cards: Card[]) {
  const supplied = cards.filter((x) => x.name.includes("supplied report"));
  const lines = [
    (row.type === "Email"
      ? row.host
      : row.type === "URL"
        ? sensitive(row.value)
          ? defang(row.host!)
          : defang(row.value)
        : row.value) +
      " · " +
      row.type +
      (row.scope ? " · " + row.scope : ""),
  ];
  if (row.type === "URL" && !supplied.length && eligible(row)) {
    const { scope, warnings } = analyzeUrl(row);
    lines.push(
      cards.some((c) => c.target)
        ? "VirusTotal scope · " + scope.kind
        : "VirusTotal disabled",
      ...warnings,
    );
    const local = cards.filter(
      (c) => c.name === "Phishing.Database" || c.name === "TweetFeed · URL",
    );
    if (local.length)
      lines.push(
        "Local URL lists completed · " +
          local.filter((c) => c.data?.["List check"]).length +
          " / " +
          local.length,
      );
  }
  const results = cards.filter((x) => x.data && Object.keys(x.data).length);
  const fields = [
    "MX",
    "SPF",
    "DMARC",
    "Disposable email",
    "Brand impersonation",
    "Suspicious characters",
    "Lookup",
    "Last seen",
    "Last synced",
    "city",
    "region",
    "country",
    "asn",
    "as name",
    "range",
    "hostname",
    "address",
    "registrantOrg",
    "Provider",
    "Provider country",
    "Provider type",
    "Username",
    "Username impersonation",
    "Domain similarity",
    "Domain existence",
    "Mail infrastructure",
    "Spoofing protection",
    "URL history",
    "Tags",
    "Validity periods",
    "registrar",
    "registration",
    "A",
    "AAAA",
    "List check",
    "Match scope",
    "Source date",
    "Last reported",
    "Reported tags",
    "Matched domain",
    "Feed updated",
    "Freshness",
    "Malware",
    "Last online",
    "Snapshot retrieved",
    "Latest source observation",
    "as domain",
    "Malicious engines",
    "Engine results",
    "Suspicious engines",
    "Abuse confidence",
    "Reports",
    "Report window",
    "Last analysis",
    "File name",
    "Digital signature",
    "Date signed",
    "Signers",
    "Product",
    "Certificate issuer",
    "Certificate organization",
    "Observed IPs",
    "Registered organization",
    "Certificate domain",
    "Certificate CN",
    "Certificate observed",
  ];
  for (const card of results) {
    if (card.name === "CIRCL hashlookup") {
      const facts = additionalFileFacts(
        card.data!,
        cards.find((x) => x.name === "VirusTotal · live")?.data,
      );
      lines.push(
        [
          card.name + " — Known file",
          ...Object.entries(facts).map(([k, v]) => k + " " + v),
        ].join(" · "),
      );
      continue;
    }
    const facts = Object.entries(card.data!).filter(
      ([key, value]) =>
        !(key === "Suspicious engines" && !parseInt(value)) &&
        !key.endsWith(" vendors") &&
        (fields.includes(key) ||
          (key !== "Attribution" && supplied.includes(card))),
    );
    if (facts.length)
      lines.push(
        card.name +
          (card.target ? " · " + defang(card.target.value) : "") +
          " — " +
          facts.map(([k, v]) => k + " " + String(v).slice(0, 120)).join(" · "),
      );
  }
  for (const card of cards.filter((x) =>
    [
      "Unavailable",
      "Timeout",
      "No records",
      "Quota exceeded",
      "No report",
      "No match",
      "Authentication failed",
    ].includes(x.status),
  ))
    lines.push(card.name + " — " + card.status);
  for (const card of supplied) lines.push(card.name + " — " + card.status);
  if (
    results.some((x, i) =>
      results
        .slice(i + 1)
        .some((other) => sameCountry(x.data!, other.data!) === false),
    )
  )
    lines.push(
      "Sources disagree on country. Network registration can differ from geolocation.",
    );
  for (const k of ["city", "region", "asn"]) {
    const unique = new Set(
      results
        .map((x) => x.data![k])
        .filter(Boolean)
        .map((x) => x.toLowerCase()),
    );
    if (unique.size > 1)
      lines.push(
        "Sources disagree on " + k + ". Review each source separately.",
      );
  }
  if (cards.some((x) => x.status === "Loading"))
    lines.push("Checking available records…");
  else if (
    !results.length &&
    cards.some(
      (x) =>
        x.status === "Ineligible address or name" ||
        x.status === "Ineligible name",
    )
  )
    lines.push("External lookup skipped for this address or name.");
  else if (
    !supplied.length &&
    !cards.some(
      (x) =>
        x.data?.["List check"] ||
        (x.name.endsWith(" · live") && x.data && !x.data["Engine results"]),
    )
  )
    lines.push(
      cards.some((x) => x.name === "IPsum")
        ? "Blocklist evidence unavailable."
        : "Reputation unconfirmed.",
    );
  if (cards.some((x) => x.data?.["List check"]))
    lines.push("Lists may overlap. A missing entry cannot establish safety.");
  for (const card of results.filter(
    (x) => x.name.startsWith("IPinfo") || x.name === "Host network · IPinfo",
  ))
    lines.push(card.data!.dataset || "IP data by IPinfo · https://ipinfo.io/");
  if (results.some((x) => x.name === "DB-IP Lite"))
    lines.push("IP Geolocation by DB-IP · https://db-ip.com/");
  return lines.join("\n");
}
