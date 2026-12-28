import { test } from "node:test";
import assert from "node:assert/strict";
import { summary } from "../src/providers";
import { parseReport } from "../src/Reports";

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

test("Pasted reports normalize IPv6 and omit links for reserved addresses", () => {
  const a = parseReport(abuse("2001:0db8:0:0:0:0:0:1"));
  const b = parseReport(vt("2001:db8::1"));
  assert.equal(a.row.value, b.row.value);
  assert.equal(a.card.data?.["Abuse confidence"], "15/100");
  assert.equal(b.card.data?.["Malicious engines"], "2 / 5");
  assert.ok(!a.card.link && !b.card.link);
});

test("Pasted reports reject malformed JSON, duplicate keys and multiple reports", () => {
  const a = vt("192.0.2.1");
  const b = abuse("192.0.2.1");
  for (const bad of [
    "",
    "{}",
    "[",
    a + b,
    "[" + a + "," + b + "]",
    '{"data":1,"data":2}',
  ])
    assert.throws(() => parseReport(bad));
});

test("Pasted IPinfo Lite data retains attribution without raw metadata", () => {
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
  const report = parseReport(source);
  const { card } = report;
  assert.equal(card.link, "https://ipinfo.io/8.8.8.8");
  assert.equal(card.data?.asn, "AS15169");
  assert.equal(card.data?.["as name"], "Google LLC");
  assert.equal(card.data?.["as domain"], "google.com");
  assert.equal(card.data?.country, "United States");
  assert.equal(card.data?.Flag, "🇺🇸");
  assert.match(card.data?.Attribution ?? "", /IPinfo/);
  assert.doesNotMatch(
    JSON.stringify(report),
    /fixture-secret|readme|unrelated|anycast/,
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
  const report = parseReport(JSON.stringify(legacy));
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
    assert.throws(() => parseReport(JSON.stringify(bad)));
  assert.throws(() =>
    parseReport('{"ip":"1.1.1.1","ip":"8.8.8.8","country":"US"}'),
  );
});

test("Pasted JSON enforces its character limit before parsing", () => {
  const a = vt("192.0.2.1");
  assert.equal(parseReport(a.padEnd(1_000_000)).row.value, "192.0.2.1");
  assert.throws(() => parseReport(a.padEnd(1_000_001)), /1,000,000 characters/);
});

test("Network registration and location conflicts stay visible in combined reports", () => {
  const ip = "8.8.8.8";
  const reports = [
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
  ].map(parseReport);
  const text = summary(
    reports[0].row,
    reports.map((r) => r.card),
  );
  assert.match(text, /Sources disagree on country.*registration/);
  assert.match(text, /Sources disagree on asn/);
  assert.equal(text.split("IP data by IPinfo").length, 2);
});
