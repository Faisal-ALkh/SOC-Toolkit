import { test } from "node:test";
import assert from "node:assert/strict";
import { parseReport } from "../src/Reports";
import { lookup, plan } from "../src/providers";
import { classify } from "../src/ioc";
import { defaults } from "../src/config";
import { feedResult, geoInfo, reverseName } from "../src/ipEvidence";
const file = (extra: Record<string, unknown> = {}) =>
  JSON.stringify({
    data: {
      type: "file",
      id: "abc1".repeat(16),
      attributes: { size: 1024, ...extra },
    },
  });
test("VT signature status is independent of product company and detection counts", () => {
  for (const [status, result] of [
    ["", "Unknown"],
    ["signed", "Present but unverified"],
    ["Invalid", "Invalid"],
    ["unsigned", "Explicitly unsigned"],
    ["Verified", "Verified by provider"],
  ]) {
    const { card, details } = parseReport(
      file({
        signature_info: { verified: status, company: "Fixture Company" },
        last_analysis_stats: {
          malicious: 0,
          suspicious: 0,
          undetected: 2,
          timeout: 1,
        },
      }),
    );
    assert.equal(card.data?.["Digital signature"], result);
    assert.equal(card.data?.["Malicious engines"], "0 / 3");
    assert.equal(card.status, "Zero detections");
    assert.doesNotMatch(JSON.stringify(details), /"Signer":"Fixture Company"/);
  }
  assert.equal(
    parseReport(file({ last_analysis_stats: { timeout: 3 } })).card.status,
    "Unknown",
  );
  assert.throws(() =>
    parseReport(file({ last_analysis_stats: { malicious: -1 } })),
  );
  assert.throws(() => parseReport(file({ sha256: "abcd".repeat(16) })));
  assert.throws(() => parseReport(file().replace('"size"', '"size":0,"size"')));
});
test("Report links use validated IDs and do not inherit input URLs", () => {
  const { card } = parseReport(
    JSON.stringify({
      data: {
        ipAddress: "192.0.2.1",
        abuseConfidenceScore: 13,
        totalReports: 3,
      },
    }),
  );
  assert.equal(card.link, undefined);
  assert.equal(card.data?.["Abuse confidence"], "13/100");
  assert.throws(() =>
    parseReport(
      JSON.stringify({
        data: { ipAddress: "8.8.8.8", abuseConfidenceScore: 101 },
      }),
    ),
  );
  const url = parseReport(
    JSON.stringify({
      data: {
        type: "url",
        id: "1".repeat(64),
        attributes: {
          url: "https://example.org/?token=hidden",
          last_analysis_stats: { malicious: 2 },
        },
      },
    }),
  );
  assert.equal(url.card.link, undefined);
  assert.equal(url.card.status, "Positive detections");
});
test("Public IP plans work without keys, protect sensitive inputs and limit disclosures", () => {
  for (const s of [
    "https://token-abc123.example.com",
    "auth-credential.example.org",
    "https://8.8.8.8/?token=fixture",
    "https://a1b2c3d4e5f6g7h8i9j0.example.com",
    "https://[::1]/x",
  ]) {
    const cards = plan(classify(s), defaults, true);
    assert.ok(!cards.some((c) => c.get || c.link), s);
  }
  assert.deepEqual(
    plan(classify("8.8.8.8"), defaults)
      .filter((c) => c.get)
      .map((c) => c.name),
    [
      "GeoJS",
      "DB-IP Lite",
      "IPinfo Lite",
      "IPsum",
      "CINS Army",
      "Feodo Tracker",
      "Reverse DNS",
    ],
  );
  assert.equal(reverseName("192.0.2.8"), "8.2.0.192.in-addr.arpa");
  assert.equal(
    reverseName("2001:db8::1"),
    "1." + "0.".repeat(23) + "8.b.d.0.1.0.0.2.ip6.arpa",
  );
});
test("GeoJS omits absent information and validates identity", () => {
  assert.throws(() => geoInfo({ ip: "8.8.8.8" }, "1.1.1.1"));
  const out = geoInfo(
    {
      ip: "2001:0db8::1",
      asn: 64512,
      city: "nil",
      accuracy: 1000,
      country_code: "SA",
      continent_code: "AS",
    },
    "2001:db8::1",
  );
  assert.equal(out.asn, undefined);
  assert.equal(out.city, undefined);
  assert.equal(out.Flag, "🇸🇦");
  assert.equal(out.continent, "Asia");
  assert.equal(out["Accuracy radius"], "1000 km");
});
test("IPinfo sends only the canonical public IP and filters the Worker response", async (t) => {
  const ip = "2001:4860:4860::8888";
  const calls: Request[] = [];
  t.mock.method(globalThis, "fetch", async (url: string, o: RequestInit) => {
    calls.push(new Request(url, o));
    return Response.json({
      ip,
      asn: "AS15169",
      as_name: "Example network",
      as_domain: "example.org",
      country_code: "US",
      country: "United States",
      continent_code: "NA",
      continent: "North America",
      token: "ignored-value",
      status: "Malicious",
    });
  });
  const sources = plan(
    classify("[2001:4860:4860:0:0:0:0:8888]:443"),
    defaults,
  ).filter((item) => item.name === "IPinfo Lite");
  assert.equal(sources.length, 1);
  assert.equal(calls.length, 0);
  const result = await lookup(sources[0], new AbortController());
  assert.equal(calls.length, 1);
  const [req] = calls;
  assert.equal(
    req.url,
    "https://soc-toolkit-backend.faisal-alkherayef.workers.dev/v1/ipinfo",
  );
  assert.equal(req.method, "POST");
  assert.equal(req.credentials, "omit");
  assert.equal(req.referrerPolicy, "no-referrer");
  assert.equal(req.redirect, "error");
  assert.equal(req.cache, "no-store");
  assert.deepEqual(Array.from(req.headers), [["content-type", "text/plain"]]);
  assert.equal(await req.text(), ip);
  assert.equal(result.status, "Live");
  assert.equal(result.data?.asn, "AS15169");
  assert.equal(result.data?.["as domain"], "example.org");
  assert.equal(result.data?.["country code"], "US");
  assert.doesNotMatch(JSON.stringify(result), /ignored-value|Malicious/);
});
test("IPinfo rejects mismatches, empty records and errors when ranges are disabled", async (t) => {
  const ip = "8.8.8.8";
  const source = plan(classify(ip), { ...defaults, ipinfo: false }).find(
    (item) => item.name === "IPinfo Lite",
  )!;
  const replies = [
    Response.json({ ip: "1.1.1.1", asn: "AS13335" }),
    Response.json({ ip }),
    Response.json(
      { ip, country_code: "US", message: "untrusted" },
      { status: 502 },
    ),
    Response.json({ ip, country_code: "US" }),
  ];
  const calls: string[] = [];
  t.mock.method(globalThis, "fetch", async (url: string) => {
    calls.push(url);
    return replies.shift();
  });
  for (let i = 0; i < 3; i++) {
    const result = await lookup(source, new AbortController());
    assert.equal(result.status, "Unavailable");
    assert.equal(result.data, undefined);
    assert.doesNotMatch(JSON.stringify(result), /untrusted|AS13335/);
  }
  const countryOnly = await lookup(source, new AbortController());
  assert.equal(countryOnly.data?.["country code"], "US");
  assert.equal(countryOnly.data?.asn, undefined);
  assert.equal(calls.length, 4);
  assert.ok(calls.every((url) => url.endsWith("/v1/ipinfo")));
});
test("Disabling live IPinfo limits requests to the site-hosted range file", async (t) => {
  const source = plan(classify("8.8.8.8"), {
    ...defaults,
    ipinfoLive: false,
  }).find((item) => item.name === "IPinfo Lite")!;
  const calls: string[] = [];
  t.mock.method(globalThis, "fetch", async (url: string) => {
    calls.push(url);
    return new Response(null, { status: 503 });
  });
  const result = await lookup(source, new AbortController());
  assert.equal(result.data, undefined);
  assert.deepEqual(calls, ["/SOC-Toolkit/network/ipinfo4.bin"]);
});
test("Cancelling a live lookup never starts a range download", async (t) => {
  const source = plan(classify("8.8.8.8"), defaults).find(
    (item) => item.name === "IPinfo Lite",
  )!;
  const controller = new AbortController();
  const calls: string[] = [];
  t.mock.method(globalThis, "fetch", async (url: string) => {
    calls.push(url);
    controller.abort();
    throw controller.signal.reason;
  });
  const result = await lookup(source, controller);
  assert.equal(result.data, undefined);
  assert.equal(calls.length, 1);
  assert.match(calls[0], /\/v1\/ipinfo$/);
});
test("Blocklist evidence matches whole addresses, shows date and rejects missing data", () => {
  const body =
    "# IPsum Threat Intelligence Feed\n# Last update: Sat, 26 Dec 2026 03:00:04 +0100\n192.0.2.10\t3\n";
  assert.match(feedResult(body, "192.0.2.10")["List check"], /3 contributing/);
  assert.match(feedResult(body, "192.0.2.1")["List check"], /No match/);
  assert.ok(feedResult(body, "192.0.2.1", Date.parse("2027-01-01")).Freshness);
  assert.throws(() => feedResult("no feed", "8.8.8.8"));
});
