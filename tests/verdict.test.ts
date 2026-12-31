import { test } from "node:test";
import assert from "node:assert/strict";
import { classify } from "../src/ioc";
import { parseReport } from "../src/Reports";
import { verdict } from "../src/verdict";
import type { Card } from "../src/providers";

const ip = classify("8.8.8.8");
const url = classify("https://example.org/test");
const domain = classify("example.org");
function check(name: string, status: string, stale = false): Card {
  return {
    name,
    status,
    data: { "List check": status, Freshness: stale ? "Historical" : "" },
  };
}

test("A fresh exact URL match is malicious even when another source fails", () => {
  const phishing = "Exact URL listed for phishing";
  const hits = [
    check("Phishing.Database", phishing),
    { name: "TweetFeed · URL", status: "Timeout" },
  ];
  const result = verdict(url, hits);
  assert.equal(result.label, "Malicious");
  assert.match(result.reason, /Phishing.Database.+exact URL/);
  assert.match(result.note, /1 list unavailable/);
  assert.equal(
    verdict(url, [check("Phishing.Database", phishing, true)]).label,
    "Suspicious",
  );
  assert.notEqual(verdict(domain, hits).label, "Malicious");
});
test("A related host or sanitized page cannot give the original URL a malicious verdict", () => {
  for (const label of [
    "Full URL",
    "Redirect URL",
    "Sanitized URL",
    "Sanitized redirect",
    "Root domain",
    "Destination subdomain",
  ]) {
    const flag = (count: number) =>
      verdict(url, [
        {
          name: "VirusTotal · " + label,
          status: "Retrieved",
          target: { label, type: "URL", value: url.value },
          data: {
            "Malicious engines": count + " / 91",
            "Suspicious engines": "0 / 91",
          },
        },
      ]);
    assert.equal(flag(1).label, "Suspicious");
    assert.equal(
      flag(3).label,
      ["Full URL", "Redirect URL"].includes(label) ? "Malicious" : "Suspicious",
    );
    assert.equal(flag(0).label, "Unknown");
  }
});
test("Only a published malware sample match escalates a file hash", () => {
  const hash = classify("af".repeat(32));
  const eset = check(
    "ESET Research",
    "Exact match in ESET Research sample hashes",
  );
  const tweet = check("TweetFeed · file", "Exact match in community reports");
  assert.equal(verdict(hash, [tweet]).label, "Suspicious");
  const result = verdict(hash, [tweet, eset]);
  assert.equal(result.label, "Malicious");
  assert.match(result.reason, /ESET/);
});
test("Host-only matches, parent domains and overlapping IP feeds are suspicious at most", () => {
  const result = verdict(url, [
    check("HaGeZi TIF Mini", "Parent domain listed"),
  ]);
  assert.equal(result.label, "Suspicious");
  assert.match(result.reason, /parent domain/);
  assert.match(result.note, /Host only/);
  const ipResult = verdict(ip, [
    check("IPsum", "Listed by 3 contributing blocklists"),
    check("CINS Army", "Listed in CINS Army"),
  ]);
  assert.equal(ipResult.label, "Suspicious");
  assert.match(ipResult.reason, /3 contributing/);
  const old = verdict(ip, [
    check("Feodo Tracker", "Historical botnet infrastructure match", true),
  ]);
  assert.match(old.reason, /past botnet/);
  assert.equal(old.label, "Suspicious");
});
test("In-flight, absent and failed evidence stays distinct from a completed miss", () => {
  const miss = check("IPsum", "No match in this snapshot");
  const loading = { name: "CINS Army", status: "Loading" };
  assert.equal(verdict(ip, [miss, loading]).label, "Checking");
  const fail = { name: "CINS Army", status: "Unavailable" };
  assert.match(verdict(ip, [fail]).reason, /No reputation lists returned/);
  const result = verdict(ip, [miss, fail]);
  assert.equal(result.label, "Unknown");
  assert.match(result.reason, /No matches in 1 list/);
  assert.match(result.note, /unavailable/);
  assert.equal(
    verdict(ip, [check("GeoJS", "Listed in CINS Army")]).label,
    "Unknown",
  );
  assert.equal(verdict(ip, []).label, "Unknown");
  assert.match(verdict(classify("00".repeat(64)), []).reason, /SHA-512/);
  assert.match(verdict(classify("2001:4860:4860::8888"), []).reason, /IPv4/);
});
test("Imported reports explicitly identify their scope and cannot establish safety", () => {
  const vt = (malicious: number) =>
    parseReport(
      JSON.stringify({
        data: {
          id: ip.value,
          type: "ip_address",
          attributes: {
            last_analysis_stats: { malicious, harmless: 4, suspicious: 0 },
          },
        },
      }),
    ).card;
  const abuse = parseReport(
    JSON.stringify({ data: { ipAddress: ip.value, abuseConfidenceScore: 60 } }),
  ).card;
  const result = verdict(ip, [vt(3), abuse]);
  assert.equal(result.label, "Suspicious");
  assert.match(result.note, /Supplied reports/);
  assert.match(result.reason, /3 \/ 7.+60\/100/);
  assert.equal(verdict(ip, [vt(0)]).label, "Unknown");
});

test("Missing engine totals and positive vendor details remain distinct", () => {
  for (const category of ["malicious", "suspicious", "undetected"]) {
    const { card, row } = parseReport(
      JSON.stringify({
        data: {
          type: "domain",
          id: "example.org",
          attributes: { last_analysis_results: { vendor: { category } } },
        },
      }),
    );
    const decision = verdict(row, [card]);
    assert.equal(
      decision.label,
      category === "undetected" ? "Unknown" : "Suspicious",
    );
    assert.doesNotMatch(decision.reason, /no positive detections/i);
  }
});
