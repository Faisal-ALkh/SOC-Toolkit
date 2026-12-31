import { EngineResults } from "./VirusResults";
import { useState } from "react";
import { classify, type Row } from "./ioc";
import {
  eligible,
  sensitive,
  ipAssociations,
  signatureState,
  type Card,
} from "./providers";

type Obj = Record<string, unknown>;
type Facts = Record<string, string>;
type Detail = {
  kind: "VirusTotal" | "AbuseIPDB" | "IPinfo";
  fields: Facts;
  counts?: Facts;
  flagged?: Facts;
  malicious?: number;
  total?: number;
  score?: number;
  vendors?: string[];
  names?: string[];
  signature?: Facts;
  chain?: Facts[];
  history?: Facts[];
};
function invalid(): never {
  throw Error("Expected a VirusTotal v3, AbuseIPDB v2 check or IPinfo report.");
}
function object(v: unknown): Obj {
  return typeof v === "object" && v !== null && !Array.isArray(v)
    ? (v as Obj)
    : {};
}
function list(v: unknown): unknown[] {
  return Array.isArray(v) ? v : [];
}
function text(v: unknown): string {
  if (typeof v === "string") return v.trim();
  if (typeof v === "number" && Number.isFinite(v)) return String(v);
  if (typeof v === "boolean") return v ? "Yes" : "No";
  return "";
}
function items(v: unknown) {
  return list(v).map(text).filter(Boolean);
}
function facts(input: Obj): Facts {
  return Object.fromEntries(
    Object.entries(input)
      .map(([key, v]) => [key, text(v)])
      .filter(([, v]) => v),
  );
}
function date(v: unknown) {
  return typeof v === "number" && v > 0 && v < 253402300800
    ? new Date(v * 1000).toISOString()
    : "";
}
function count(v: unknown): number {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0
    ? v
    : invalid();
}
function single(text: string): Obj {
  if (text.length > 1000000)
    throw Error("Report exceeds 1,000,000 characters.");
  let root: Obj;
  try {
    root = object(JSON.parse(text));
  } catch {
    invalid();
  }
  // JSON.parse alone silently accepts multiple values for the same identity.
  const stack: Set<string>[] = [];
  for (const [token] of text.matchAll(/"(?:[^"\\]|\\.)*"\s*:?|[{}]/g)) {
    if (token === "{") stack.push(new Set());
    else if (token === "}") stack.pop();
    else if (token.endsWith(":")) {
      const key = JSON.parse(token.slice(0, -1)),
        keys = stack.at(-1);
      if (!keys || keys.has(key)) invalid();
      keys.add(key);
    }
    if (stack.length > 64) invalid();
  }
  return root;
}
function identity(id: unknown, kind: string) {
  if (typeof id !== "string" || !id || id.length > 8192) invalid();
  const row = classify(id);
  if (kind === "ip_address") {
    if (
      !row.type.startsWith("IP") ||
      !/^[a-f\d:.]+$/i.test(id) ||
      (id.includes(":") && row.type === "IPv4")
    )
      invalid();
  } else if (kind === "domain") {
    if (row.type !== "Domain" || row.value !== id.toLowerCase()) invalid();
  } else if (kind === "url") {
    if (
      row.type !== "URL" ||
      !/^https?:\/\//i.test(id) ||
      /(\[\.\]|\(\.\))/.test(id.split("/")[2])
    )
      invalid();
  } else if (kind !== "file" || row.type !== "SHA-256") invalid();
  return row;
}

function ipinfo(d: Obj) {
  const row = identity(d.ip, "ip_address");
  // Only project fields from IPinfo's flat Lite or legacy response. Never
  // forward a readme link, access token, or arbitrary report metadata.
  if (
    ["data", "id", "ipAddress", "attributes", "type", "error"].some((k) =>
      Object.hasOwn(d, k),
    )
  )
    invalid();
  const field = (key: string, format?: RegExp) => {
    const v = d[key];
    if (v == null || v === "") return "";
    if (
      typeof v !== "string" ||
      v.length > 256 ||
      /[\p{Cc}\p{Cf}]|:\/\/|(?:token|password|key)\s*[:=]|bearer\s+/iu.test(
        v,
      ) ||
      (format && !format.test(v))
    )
      invalid();
    return v.trim();
  };
  const lite = [
    "asn",
    "as_domain",
    "as_name",
    "continent_code",
    "country_code",
    "continent",
  ].some((k) => Object.hasOwn(d, k));
  const legacy = [
    "org",
    "loc",
    "hostname",
    "postal",
    "region",
    "city",
    "timezone",
  ].some((k) => Object.hasOwn(d, k));
  if (lite && legacy) invalid();
  for (const flag of ["anycast", "bogon"])
    if (d[flag] != null && typeof d[flag] !== "boolean") invalid();
  const code = field(lite ? "country_code" : "country", /^[A-Z]{2}$/);
  const org = field("org");
  const parsed = /^(AS\d{1,10})(?:\s+(.+))?$/.exec(org);
  const asn = field("asn", /^AS\d{1,10}$/) || parsed?.[1];
  if (asn && Number(asn.slice(2)) > 4294967295) invalid();
  const loc = field("loc", /^-?\d{1,2}(?:\.\d+)?,-?\d{1,3}(?:\.\d+)?$/);
  if (loc) {
    const [lat, lon] = loc.split(",").map(Number);
    if (Math.abs(lat) > 90 || Math.abs(lon) > 180) invalid();
  }
  if (!code && !asn && !org && !loc && d.bogon !== true) invalid();
  const data = facts({
    country: lite ? field("country") : code,
    "country code": code,
    continent: field("continent"),
    "continent code": field("continent_code", /^(AF|AN|AS|EU|NA|OC|SA)$/),
    asn,
    "as name": field("as_name") || parsed?.[2],
    "as domain": field("as_domain"),
    organization: !parsed ? org : "",
    hostname: field("hostname"),
    city: field("city"),
    region: field("region"),
    postal: field("postal"),
    "time zone": field("timezone"),
    "estimated coordinates": loc,
    anycast: d.anycast,
    bogon: d.bogon,
    Attribution: "IP data by IPinfo · https://ipinfo.io/",
  });
  if (code)
    data.Flag = String.fromCodePoint(
      ...Array.from(code, (c) => c.charCodeAt(0) + 127397),
    );
  const card: Card = {
    name: "IPinfo · supplied report",
    status: "Supplied network data",
    data,
  };
  if (eligible(row)) card.link = "https://ipinfo.io/" + row.value;
  const details: Detail = {
    kind: "IPinfo",
    fields: Object.fromEntries(
      Object.entries(data).filter(([key]) => key !== "Attribution"),
    ),
  };
  return { row, card, details };
}

function signature(info: Obj) {
  const chain = [
    "signers details",
    "counter signers details",
    "certificate chain",
  ].flatMap((key) =>
    list(info[key]).map((c) => {
      const cert = object(c);
      return facts({
        Role: key,
        Subject: cert.name ?? cert.subject,
        Issuer: cert["cert issuer"] ?? cert.issuer,
        Status: cert.status,
        "Valid from": cert["valid from"],
        "Valid to": cert["valid to"],
        "Serial number": cert["serial number"],
        Algorithm: cert.algorithm,
      });
    }),
  );
  const status = text(info.verified),
    signer =
      text(info.signers) ||
      text(info.signer) ||
      chain.find((c) => c.Role === "signers details")?.Subject;
  const result = signatureState(
    status,
    Boolean(signer || chain.length || info["signing date"] || info.CDHash),
  );
  const fields = facts({
    "Digital signature": result,
    "Verification result": status,
    Signer: signer,
    Publisher: info.publisher,
    Issuer: info.issuer,
    Subject: info.subject,
    "Signing time": info["signing date"],
    "Counter signers": info["counter signers"],
    "Team identifier": info.TeamIdentifier,
    "Code directory hash": info.CDHash,
  });
  return { fields, chain };
}
function abuse(d: Obj) {
  const row = identity(d.ipAddress, "ip_address");
  const score = count(d.abuseConfidenceScore);
  if (score > 100 || d.type != null || d.attributes != null || d.id != null)
    invalid();
  const reports = list(d.reports).map(object);
  const data = facts({
    "country code":
      typeof d.countryCode === "string" && /^[a-z]{2}$/i.test(d.countryCode)
        ? d.countryCode.toUpperCase()
        : undefined,
    "Abuse confidence": score + "/100",
    "Total reports": d.totalReports == null ? undefined : count(d.totalReports),
    "Distinct reporters":
      d.numDistinctUsers == null ? undefined : count(d.numDistinctUsers),
    "Last report": d.lastReportedAt,
    "Report window":
      d.maxAgeInDays == null ? "Unknown" : count(d.maxAgeInDays) + " days",
  });
  const details: Detail = {
    kind: "AbuseIPDB",
    score,
    fields: facts({
      "Total reports": data["Total reports"],
      "Distinct reporters": data["Distinct reporters"],
      "Last report": data["Last report"],
      "Report window": data["Report window"],
      ISP: d.isp,
      Domain: d.domain,
      "Usage type": d.usageType,
      Country: d.countryName ?? d.countryCode,
      Hostnames: items(d.hostnames).join(", "),
      Tor: d.isTor,
      "Category IDs": [
        ...new Set(reports.flatMap((r) => items(r.categories))),
      ].join(", "),
    }),
    history: reports.map((r) =>
      facts({
        "Reported at": r.reportedAt,
        "Category IDs": items(r.categories).join(", "),
        "Reporter country": r.reporterCountryName ?? r.reporterCountryCode,
        Comment: r.comment,
      }),
    ),
  };
  const card: Card = {
    name: "AbuseIPDB · supplied report",
    status: "Reported abuse confidence " + score + "/100",
    data,
  };
  if (eligible(row)) card.link = "https://www.abuseipdb.com/check/" + row.value;
  return { row, card, details };
}
export function parseReport(source: string): {
  row: Row;
  card: Card;
  details: unknown;
} {
  const root = single(source);
  if (Object.hasOwn(root, "ip")) return ipinfo(root);
  if (Object.keys(root).some((key) => !["data", "meta", "links"].includes(key)))
    invalid();
  const d = object(root.data);
  if (Object.hasOwn(d, "ipAddress")) return abuse(d);
  const a = object(d.attributes),
    kind = text(d.type);
  if (
    Object.keys(d).some(
      (k) =>
        ![
          "type",
          "id",
          "links",
          "attributes",
          "relationships",
          "context_attributes",
        ].includes(k),
    ) ||
    !Object.keys(a).length ||
    typeof d.id !== "string" ||
    d.type !== kind
  )
    invalid();
  if (kind === "url" && !/^[\da-f]{64}$/i.test(d.id)) invalid();
  const row = identity(kind === "url" ? a.url : d.id, kind);
  if (
    kind === "file" &&
    a.sha256 != null &&
    text(a.sha256).toLowerCase() !== row.value
  )
    invalid();
  if (
    kind === "file" &&
    ((a.md5 != null && !/^[\da-f]{32}$/i.test(text(a.md5))) ||
      (a.sha1 != null && !/^[\da-f]{40}$/i.test(text(a.sha1))))
  )
    invalid();
  const entries = Object.entries(object(a.last_analysis_stats));
  const stats = Object.fromEntries(entries.map(([key, v]) => [key, count(v)]));
  const total = Object.values(stats).reduce((sum, n) => sum + n, 0);
  if (!Number.isSafeInteger(total)) invalid();
  const { malicious, suspicious } = stats;
  const vendors = Object.entries(object(a.last_analysis_results));
  const flagged = vendors.filter(([, v]) =>
    ["malicious", "suspicious"].includes(
      text(object(v).category).toLowerCase(),
    ),
  ).length;
  const status =
    malicious > 0
      ? "Positive detections"
      : suspicious > 0
        ? "Suspicious results"
        : flagged
          ? "Flagged vendor results"
          : total &&
              malicious === 0 &&
              suspicious === 0 &&
              (stats.harmless || stats.undetected)
            ? "Zero detections"
            : "Unknown";
  const data = facts({
    "country code":
      kind === "ip_address" &&
      typeof a.country === "string" &&
      /^[a-z]{2}$/i.test(a.country)
        ? a.country.toUpperCase()
        : undefined,
    asn:
      kind === "ip_address" &&
      typeof a.asn === "number" &&
      Number.isSafeInteger(a.asn) &&
      a.asn > 0 &&
      a.asn < 4294967295
        ? "AS" + a.asn
        : undefined,
    "Report type": kind,
    "Analysis date": date(a.last_analysis_date),
    "Flagged vendor entries": flagged ? String(flagged) : undefined,
    "Malicious engines":
      malicious != null && total ? malicious + " / " + total : undefined,
    "Suspicious engines":
      suspicious && total ? suspicious + " / " + total : undefined,
  });
  const votes = object(a.total_votes);
  if (kind === "ip_address") {
    const who = text(a.whois).slice(0, 65536);
    Object.assign(
      data,
      ipAssociations({
        organization: (who.match(/^[ \t]*org-?name[ \t]*:[ \t]*([^\r\n]+)/im) ||
          who.match(/^[ \t]*organization[ \t]*:[ \t]*([^\r\n]+)/im))?.[1],
        certificate: object(object(a.last_https_certificate).subject).CN,
        observed: a.last_https_certificate_date,
      }),
    );
  }
  const details: Detail = {
    kind: "VirusTotal",
    counts: facts(
      Object.fromEntries(
        Object.entries(stats).filter(
          ([key, value]) => key !== "suspicious" || value !== 0,
        ),
      ),
    ),
    flagged: Object.fromEntries(
      ["malicious", "suspicious"].map((key) => [
        key + " vendors",
        vendors
          .filter(([, v]) => text(object(v).category).toLowerCase() === key)
          .map(([name, v]) => text(object(v).engine_name) || name)
          .join("\n"),
      ]),
    ),
    total,
    malicious,
    fields: facts({
      "Report type": data["Report type"],
      "Analysis date": data["Analysis date"],
      "Suspicious engines": data["Suspicious engines"],
      Reputation: a.reputation,
      "Malicious community votes": votes.malicious,
      "Harmless community votes": votes.harmless,
      Tags: items(a.tags).join(", "),
      ASN: a.asn,
      "AS owner": a.as_owner,
      "Registered organization": data["Registered organization"],
      "Certificate CN": data["Certificate CN"],
      "Certificate observed": data["Certificate observed"],
      "Registration country": a.country,
      "Network range": a.network,
      Registrar: a.registrar,
      "Registration date":
        kind === "domain" ? date(a.creation_date) : undefined,
      "Last modification": date(a.last_modification_date),
      "First submission": date(a.first_submission_date),
      "Last submission": date(a.last_submission_date),
      "Submission count": a.times_submitted,
      Categories: Object.entries(object(a.categories))
        .map(([k, v]) => k + ": " + text(v))
        .join("\n"),
      "DNS records": list(a.last_dns_records)
        .map((x) => text(object(x).type) + " " + text(object(x).value))
        .join("\n"),
    }),
    vendors: vendors.map(([key, v]) => {
      const r = object(v);
      return [
        text(r.engine_name) || key,
        text(r.category) || "Unknown",
        text(r.result),
        date(r.engine_update),
      ]
        .filter(Boolean)
        .join(" · ");
    }),
  };
  if (kind === "file") {
    const info = object(a.signature_info),
      sig = signature(info),
      classification = object(a.popular_threat_classification);
    details.chain = sig.chain;
    details.signature = sig.fields;
    data["Digital signature"] = sig.fields["Digital signature"];
    details.names = items(a.names);
    Object.assign(
      details.fields,
      facts({
        "SHA-256": row.value,
        "SHA-1": a.sha1,
        MD5: a.md5,
        "Common name": a.meaningful_name,
        "File type": a.type_description,
        Extension: a.type_extension,
        "Size (bytes)": a.size,
        Description: info.description,
        Product: info.product,
        Version: info["file version"] ?? info["product version"],
        Company: info.company,
        "Reported creation": date(a.creation_date),
        "PE timestamp": date(object(a.pe_info).timestamp),
        "Threat label": classification.suggested_threat_label,
        Family: list(classification.popular_threat_name)
          .map((v) => text(object(v).value))
          .join(", "),
        "Threat classifications": list(classification.popular_threat_category)
          .map((v) => text(object(v).value))
          .join(", "),
      }),
    );
  }
  const card: Card = { name: "VirusTotal · supplied report", status, data };
  if (
    kind === "file" ||
    (eligible(row) && !row.issue && (kind !== "url" || !sensitive(row.value)))
  ) {
    card.link =
      "https://www.virustotal.com/gui/" +
      (kind === "ip_address" ? "ip-address" : kind) +
      "/" +
      (kind === "url" ? d.id : row.value);
  }
  return { row, card, details };
}

function Facts({ fields }: { fields: Facts }) {
  return (
    <dl>
      {Object.entries(fields).map(([label, value]) => (
        <div key={label}>
          <dt>{label}</dt>
          <dd>{value}</dd>
        </div>
      ))}
    </dl>
  );
}
export function Searchable({
  label,
  items,
}: {
  label: string;
  items: string[];
}) {
  const [filter, setFilter] = useState("");
  const visible = items.filter((item) =>
    item.toLowerCase().includes(filter.toLowerCase()),
  );
  return (
    <details>
      <summary>
        {label} ({items.length})
      </summary>
      <label>
        Search {label.toLowerCase()}
        <input
          type="search"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
        />
      </label>
      <ul>
        {visible.slice(0, 200).map((value, i) => (
          <li key={i}>{value}</li>
        ))}
      </ul>
      {visible.length > 200 && (
        <small>
          Showing 200 of {visible.length}. Refine your search to narrow results.
        </small>
      )}
      {!visible.length && <small>No matches</small>}
    </details>
  );
}
export function ReportDetails({ details }: { details: unknown }) {
  const d = details as Detail;
  return (
    <section>
      <h2>{d.kind} · supplied report</h2>
      {d.kind === "VirusTotal" && (
        <>
          {d.total !== undefined &&
            d.total > 0 &&
            d.malicious !== undefined && (
              <div className="row">
                <svg
                  style={{ width: 74, height: 74 }}
                  viewBox="0 0 40 40"
                  aria-hidden="true"
                >
                  <circle
                    cx="20"
                    cy="20"
                    r="16"
                    stroke="var(--border)"
                    fill="none"
                    strokeWidth="4"
                  />
                  <circle
                    cx="20"
                    cy="20"
                    r="16"
                    stroke="#e06c65"
                    fill="none"
                    pathLength="100"
                    transform="rotate(-90 20 20)"
                    strokeWidth="4"
                    strokeDasharray={
                      String((100 * d.malicious) / d.total) + " 100"
                    }
                  />
                </svg>
                <strong className={d.malicious ? "vtBad" : ""}>
                  {d.malicious} malicious / {d.total} total engine results
                </strong>
              </div>
            )}
          {d.flagged && <EngineResults data={d.flagged} />}
          {d.counts && <Facts fields={d.counts} />}
          <p>Zero detections do not establish safety.</p>
        </>
      )}
      {d.score !== undefined && (
        <>
          <label>
            Abuse confidence · {d.score} / 100
            <progress
              style={{ width: "100%", accentColor: "var(--teal)" }}
              value={d.score}
              max={100}
            />
          </label>
          <p>
            This score does not measure the probability of malicious activity.
          </p>
        </>
      )}
      <Facts fields={d.fields} />
      {d.kind === "IPinfo" && (
        <a href="https://ipinfo.io/" target="_blank" rel="noopener noreferrer">
          IP data by IPinfo
        </a>
      )}
      {d.signature && (
        <>
          <h3>Digital signature</h3>
          <Facts fields={d.signature} />
          <p>A verified signature alone cannot establish safety.</p>
        </>
      )}
      {!!d.chain?.length && (
        <details>
          <summary>Certificate chain</summary>
          {d.chain.slice(0, 100).map((c, i) => (
            <Facts key={i} fields={c} />
          ))}
        </details>
      )}
      {!!d.names?.length && <Searchable label="File names" items={d.names} />}
      {!!d.vendors?.length && (
        <Searchable label="Vendor classifications" items={d.vendors} />
      )}
      {!!d.history?.length && (
        <details>
          <summary>Report history ({d.history.length})</summary>
          {d.history.slice(0, 100).map((v, i) => (
            <Facts key={i} fields={v} />
          ))}
          {d.history.length > 100 && <small>Showing first 100 reports.</small>}
        </details>
      )}
    </section>
  );
}
