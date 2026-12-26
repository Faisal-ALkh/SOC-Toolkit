import { useState } from "react";
import { classify, type Row } from "./ioc";
import { eligible, sensitive, type Card } from "./providers";

type Obj = Record<string, unknown>;
type Facts = Record<string, string>;
type Detail = {
  kind: "VirusTotal" | "AbuseIPDB";
  fields: Facts;
  counts?: Facts;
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
  throw Error(
    "Expected one valid VirusTotal v3 object or AbuseIPDB v2 check response.",
  );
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
  if (Object.keys(root).some((key) => !["data", "meta", "links"].includes(key)))
    invalid();
  return object(root.data);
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
  const result = /^(unsigned|not signed)$/i.test(status)
    ? "Explicitly unsigned"
    : /invalid|revoked|expired|not (?:time )?valid|bad signature|digest mismatch/i.test(
          status,
        )
      ? "Invalid"
      : /^(valid|verified)$/i.test(status)
        ? "Verified by provider"
        : status.toLowerCase() === "signed" ||
            signer ||
            chain.length ||
            info["signing date"] ||
            info.CDHash ||
            /unverified|not verified/i.test(status)
          ? "Present but unverified"
          : "Unknown";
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
  const d = single(source);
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
  const status =
    malicious > 0
      ? "Positive detections"
      : suspicious > 0
        ? "Suspicious results"
        : total &&
            malicious === 0 &&
            suspicious === 0 &&
            (stats.harmless || stats.undetected)
          ? "Zero detections"
          : "Unknown";
  const data = facts({
    "Report type": kind,
    "Analysis date": date(a.last_analysis_date),
    "Malicious engines":
      malicious != null && total ? malicious + " / " + total : undefined,
    "Suspicious engines":
      suspicious != null && total ? suspicious + " / " + total : undefined,
  });
  const votes = object(a.total_votes);
  const details: Detail = {
    kind: "VirusTotal",
    counts: facts(stats),
    total,
    malicious,
    fields: facts({
      Reputation: a.reputation,
      "Malicious community votes": votes.malicious,
      "Harmless community votes": votes.harmless,
      Tags: items(a.tags).join(", "),
      ASN: a.asn,
      "AS owner": a.as_owner,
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
    vendors: Object.entries(object(a.last_analysis_results)).map(([key, v]) => {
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
function Searchable({ label, items }: { label: string; items: string[] }) {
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
                <strong>
                  {d.malicious} malicious / {d.total} total engine results
                </strong>
              </div>
            )}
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
