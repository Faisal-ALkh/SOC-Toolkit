import { test } from "node:test";
import assert from "node:assert/strict";
import { parseReport } from "../src/Reports";
import { lookup, plan } from "../src/providers";
import { verdict } from "../src/verdict";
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
    ["signed", "Signed"],
    ["Signed file, valid signature", "Verified by provider"],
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
    const cards = plan(classify(s), defaults);
    assert.ok(!cards.some((c) => c.get || c.link), s);
  }
  assert.deepEqual(
    plan(classify("8.8.8.8"), defaults)
      .filter((c) => c.get)
      .map((c) => c.name),
    [
      "GeoJS",
      "DB-IP Lite",
      "IPinfo",
      "IPsum",
      "CINS Army",
      "Feodo Tracker",
      "Reverse DNS",
      "VirusTotal · live",
      "AbuseIPDB · live",
    ],
  );
  assert.equal(reverseName("192.0.2.8"), "8.2.0.192.in-addr.arpa");
  assert.equal(
    reverseName("2001:db8::1"),
    "1." + "0.".repeat(23) + "8.b.d.0.1.0.0.2.ip6.arpa",
  );
});
const reports = (input: string, vtLive = true, abuseLive = true) =>
  plan(classify(input), { ...defaults, vtLive, abuseLive }).filter(
    (p) => p.name.endsWith(" · live") && p.get,
  );
const retrieve = async (input: string, vt = true, abuse = true) => {
  const controller = new AbortController();
  return Promise.all(
    reports(input, vt, abuse).map((p) => lookup(p, controller)),
  );
};
test("Explicit URL authorities remain distinct from ambiguous filenames and private hosts", () => {
  for (const host of [
    "archive.zip",
    "video.mov",
    "example.sh",
    "auth.example.org",
  ]) {
    const url = "https://" + host + "/login";
    const cards = plan(classify(url), defaults);
    assert.ok(
      cards.some((x) => x.target?.value === url),
      url,
    );
    assert.ok(
      cards.some((x) => x.target?.value === host),
      host,
    );
  }
  for (const input of [
    "archive.zip",
    "video.mov",
    "example.sh",
    "https://auth-credential.example.org/login",
    "https://tenant-12.example.org/login",
    "https://secret.zip/login",
  ]) {
    const cards = plan(classify(input), defaults);
    assert.ok(!cards.some((x) => x.get || x.link), input);
  }
});
test("One reputation request shares only a validated address, hostname or file digest", async (t) => {
  const calls: Request[] = [];
  t.mock.method(globalThis, "fetch", async (url: string, o: RequestInit) => {
    calls.push(new Request(url, o));
    return Response.json({
      vt: { status: "unknown" },
      abuse: { status: "unknown" },
    });
  });
  for (const input of [
    "8.8.8.8",
    "[2001:4860:4860::8888]:443",
    "www.example.org",
    "https://user:pass@www.example.org/path?token=test#fragment",
    "https://8.8.8.8/path",
    "ab12".repeat(8),
    "ab12".repeat(10),
    "ab12".repeat(16),
  ]) {
    const row = classify(input);
    const { type, value } = row.host ? classify(row.host) : row;
    const abuse = type.startsWith("IP");
    const cards = await retrieve(input);
    assert.equal(cards.length, abuse ? 2 : 1, input);
    assert.equal(calls.length, 1);
    const req = calls.pop()!;
    assert.equal(req.method, "POST");
    assert.equal(
      req.url,
      "https://soc-toolkit-backend.faisal-alkherayef.workers.dev/v1/reputation",
    );
    assert.equal(req.referrerPolicy, "no-referrer");
    assert.equal(req.credentials, "omit");
    assert.equal(req.cache, "no-store");
    assert.equal(req.redirect, "error");
    assert.deepEqual(Array.from(req.headers), [["content-type", "text/plain"]]);
    assert.deepEqual(JSON.parse(await req.text()), {
      type,
      value,
      vt: true,
      abuse,
    });
  }
  for (const input of [
    "10.1.2.3",
    "2001:db8::8",
    "http://localhost/about",
    "secret.example.org",
    "https://8.8.8.8/?token=private",
    "user@host.internal",
    "ab12".repeat(32),
  ])
    assert.deepEqual(reports(input), [], input);
  assert.deepEqual(reports("8.8.8.8", false, false), []);
  assert.deepEqual(reports("example.org", false, true), []);
  for (const vt of [true, false]) {
    const cards = await retrieve("8.8.8.8", vt, !vt);
    assert.equal(cards.length, 1);
    assert.equal(cards[0].name, vt ? "VirusTotal · live" : "AbuseIPDB · live");
    assert.deepEqual(JSON.parse(await calls.pop()!.text()), {
      type: "IPv4",
      value: "8.8.8.8",
      vt,
      abuse: !vt,
    });
  }
  assert.equal(calls.length, 0);
});
test("Live reputation handles independent detections, misses and limits without declaring an IOC safe", async (t) => {
  const ip = "8.8.8.8";
  const vt = {
    status: "ok",
    malicious: 0,
    suspicious: 0,
    total: 90,
    date: Math.floor(Date.now() / 1000),
  };
  const abuse = { status: "ok", score: 0, reports: 20, days: 90 };
  const responses = [
    { vt, abuse },
    { vt: { ...vt, malicious: 2 }, abuse: { status: "limited" } },
    { vt: { status: "unknown" }, abuse: { ...abuse, score: 64 } },
    { vt: { status: "limited" }, abuse: { status: "unavailable" } },
    { vt: { ...vt, suspicious: 1 } },
    { vt: { ...vt, malicious: 91 }, abuse: { ...abuse, score: 101 } },
  ];
  t.mock.method(globalThis, "fetch", async () =>
    Response.json({ ...responses.shift(), token: "private-value" }),
  );
  const clean = await retrieve(ip);
  assert.equal(verdict(classify(ip), clean).label, "Unknown");
  assert.equal(clean[0].data?.["Malicious engines"], "0 / 90");
  assert.equal(clean[1].data?.["Abuse confidence"], "0/100");
  assert.doesNotMatch(JSON.stringify(clean), /private-value/);
  const flagged = await retrieve(ip);
  assert.equal(flagged[1].status, "Quota exceeded");
  assert.equal(verdict(classify(ip), flagged).label, "Suspicious");
  assert.match(verdict(classify(ip), flagged).reason, /VirusTotal/);
  const reported = await retrieve(ip);
  assert.equal(reported[0].status, "No report");
  assert.equal(verdict(classify(ip), reported).label, "Suspicious");
  assert.match(verdict(classify(ip), reported).reason, /AbuseIPDB/);
  const limited = await retrieve(ip);
  assert.deepEqual(
    limited.map((p) => p.status),
    ["Quota exceeded", "Unavailable"],
  );
  assert.equal(verdict(classify(ip), limited).label, "Unknown");
  const url = "https://example.org/test";
  const hostOnly = await retrieve(url);
  assert.equal(verdict(classify(url), hostOnly).label, "Suspicious");
  const invalid = await retrieve(ip);
  assert.equal(verdict(classify(ip), invalid).label, "Unknown");
  assert.ok(invalid.every((p) => !p.data));
});
test("Provider authentication failures preserve the other provider's evidence", async (t) => {
  const ip = "8.8.8.8";
  const denied = { status: "unauthorized", message: "private-value" };
  const responses = [
    { vt: denied, abuse: { status: "ok", score: 64, reports: 20, days: 90 } },
    {
      vt: { status: "ok", malicious: 2, suspicious: 0, total: 90 },
      abuse: denied,
    },
    { vt: denied, abuse: denied },
  ];
  t.mock.method(globalThis, "fetch", async () =>
    Response.json(responses.shift()),
  );
  const abuse = await retrieve(ip);
  assert.equal(abuse[0].status, "Authentication failed");
  assert.equal(abuse[1].data?.["Abuse confidence"], "64/100");
  assert.match(verdict(classify(ip), abuse).reason, /AbuseIPDB/);
  const vt = await retrieve(ip);
  assert.equal(vt[1].status, "Authentication failed");
  assert.equal(vt[0].data?.["Malicious engines"], "2 / 90");
  assert.match(verdict(classify(ip), vt).reason, /VirusTotal/);
  const neither = await retrieve(ip);
  assert.ok(
    neither.every((p) => p.status === "Authentication failed" && !p.data),
  );
  assert.equal(verdict(classify(ip), neither).label, "Unknown");
  assert.doesNotMatch(JSON.stringify([abuse, vt, neither]), /private-value/);
});
test("Metadata-only records do not count as clean scans", async (t) => {
  t.mock.method(globalThis, "fetch", async () =>
    Response.json({
      vt: {
        status: "incomplete",
        name: "example.exe",
        malicious: 0,
        suspicious: 0,
        total: 3,
      },
    }),
  );
  const hash = "ab12".repeat(16);
  const cards = await retrieve(hash);
  assert.equal(cards[0].data?.["File name"], "example.exe");
  assert.equal(cards[0].data?.["Malicious engines"], undefined);
  assert.equal(verdict(classify(hash), cards).label, "Unknown");
  assert.match(verdict(classify(hash), cards).reason, /No usable/);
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
  assert.ok(!("Accuracy radius" in out));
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
  ).filter((item) => item.name === "IPinfo");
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
    (item) => item.name === "IPinfo",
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
  }).find((item) => item.name === "IPinfo")!;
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
    (item) => item.name === "IPinfo",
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
