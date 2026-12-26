import { test } from "node:test";
import assert from "node:assert/strict";
import { summary } from "../src/providers";
import { parseReportFiles } from "../src/ReportFiles";

const vt = (id: string) =>
  JSON.stringify({
    data: {
      id,
      type: "ip_address",
      attributes: { last_analysis_stats: { malicious: 2, harmless: 3 } },
    },
  });
const abuse = (ipAddress: string) =>
  JSON.stringify({ data: { ipAddress, abuseConfidenceScore: 15 } });

test("Local report pairs keep each provider's data and match normalized IPv6", () => {
  const [a, b] = parseReportFiles([
    abuse("2001:0db8:0:0:0:0:0:1"),
    vt("2001:db8::1"),
  ]);
  assert.equal(a.row.value, b.row.value);
  assert.equal(a.card.data?.["Abuse confidence"], "15/100");
  assert.equal(b.card.data?.["Malicious engines"], "2 / 5");
  assert.ok(!a.card.link && !b.card.link);
});

test("Local imports reject different indicators, duplicate sources and invalid pairs", () => {
  const a = vt("192.0.2.1");
  const b = abuse("192.0.2.1");
  assert.throws(() => parseReportFiles([]), /one to three/);
  assert.throws(() => parseReportFiles([a, b, a, b]), /one to three/);
  assert.throws(() => parseReportFiles([a, b, a]), /one report per provider/);
  assert.throws(() => parseReportFiles([a, a]), /one report per provider/);
  assert.throws(() => parseReportFiles([b, b]), /one report per provider/);
  assert.throws(() => parseReportFiles([a, abuse("192.0.2.2")]), /same IP/);
  assert.throws(() => parseReportFiles([a, "{}"]));
  assert.throws(() => parseReportFiles([b, '{"data":1,"data":2}']));
});

test("Local IPinfo Lite joins matching reports with attribution and no raw metadata", () => {
  const ip = "8.8.8.8";
  const source = JSON.stringify({
    ip,
    asn: "AS15169",
    as_name: "Google LLC",
    as_domain: "google.com",
    country: "United States",
    country_code: "US",
    continent: "North America",
    continent_code: "NA",
    token: "fixture-secret",
    readme: "https://example.org/?token=fixture-secret",
    unrelated: { secret: "fixture-secret" },
  });
  const reports = parseReportFiles([vt(ip), abuse(ip), source]);
  assert.equal(reports.length, 3);
  const card = reports[2].card;
  assert.equal(card.link, "https://ipinfo.io/8.8.8.8");
  assert.equal(card.data?.asn, "AS15169");
  assert.equal(card.data?.["as name"], "Google LLC");
  assert.equal(card.data?.["as domain"], "google.com");
  assert.equal(card.data?.country, "United States");
  assert.equal(card.data?.Flag, "🇺🇸");
  assert.match(card.data?.Attribution ?? "", /IPinfo/);
  assert.doesNotMatch(
    JSON.stringify(reports),
    /fixture-secret|readme|unrelated|anycast/,
  );
  assert.throws(
    () =>
      parseReportFiles([
        vt(ip),
        abuse(ip),
        JSON.stringify({ ip: "1.1.1.1", asn: "AS13335" }),
      ]),
    /same IP/,
  );
  assert.throws(
    () => parseReportFiles([source, abuse(ip), source]),
    /one report per provider/,
  );
});

test("IPinfo legacy imports validate location, keep provider fields and reject ambiguous reports", () => {
  const ip = "192.0.2.1";
  const legacy = {
    ip,
    country: "US",
    loc: "42.35,-71.05",
    city: "Boston",
    org: "AS64512 Example",
    anycast: true,
  };
  const [report] = parseReportFiles([JSON.stringify(legacy)]);
  assert.equal(report.card.link, undefined);
  assert.equal(report.card.data?.city, "Boston");
  assert.equal(report.card.data?.asn, "AS64512");
  assert.equal(report.card.data?.["as name"], "Example");
  assert.equal(report.card.data?.anycast, "Yes");
  for (const bad of [
    { ip },
    { ...legacy, ip: "192.0.2.1:80" },
    { ...legacy, country: "USA" },
    { ...legacy, loc: "95,170" },
    { ...legacy, asn: "AS1234" },
    { ...legacy, data: { ipAddress: ip } },
    { ...legacy, anycast: "false" },
    { ...legacy, city: { value: "Boston" } },
    { ...legacy, hostname: "https://example.org/?token=hidden" },
  ])
    assert.throws(() => parseReportFiles([JSON.stringify(bad)]));
  assert.throws(() =>
    parseReportFiles(['{"ip":"1.1.1.1","ip":"8.8.8.8","country":"US"}']),
  );
});

test("Local imports accept one JSON report and enforce a per-file UTF-8 byte limit", () => {
  const a = vt("192.0.2.1");
  const b = abuse("192.0.2.1");
  assert.equal(parseReportFiles(["\uFEFF" + a]).length, 1);
  assert.equal(
    parseReportFiles([a.padEnd(1_000_000), b.padEnd(1_000_000)]).length,
    2,
  );
  assert.throws(() => parseReportFiles([a.padEnd(1_000_001)]), /1 MB/);
  assert.throws(() => parseReportFiles(["é".repeat(500_001)]), /1 MB/);
});

test("Network registration and location conflicts stay visible in combined reports", () => {
  const ip = "8.8.8.8";
  const reports = parseReportFiles([
    JSON.stringify({
      data: {
        type: "ip_address",
        id: ip,
        attributes: { country: "US", asn: 15169 },
      },
    }),
    JSON.stringify({
      data: { ipAddress: ip, countryCode: "CA", abuseConfidenceScore: 17 },
    }),
    JSON.stringify({
      ip,
      asn: "AS321",
      country_code: "DE",
      country: "Germany",
    }),
  ]);
  const text = summary(
    reports[0].row,
    reports.map((r) => r.card),
  );
  assert.match(text, /Sources disagree on country.*registration/);
  assert.match(text, /Sources disagree on asn/);
  assert.equal(text.split("IP data by IPinfo").length, 2);
});
