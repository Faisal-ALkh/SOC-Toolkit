import { test } from "node:test";
import assert from "node:assert/strict";
import { classify, extract, merge } from "../src/ioc.ts";
import { render, split, table } from "../src/query.ts";
import { initial, bounds, local } from "../src/time.ts";
import { defaults, sessionDefaults } from "../src/config.ts";
import { clean, decode, hex } from "../src/codec.ts";
import {
  defang,
  inspect,
  lookup,
  plan,
  registration,
  sensitive,
  summary,
} from "../src/providers.ts";

const riyadh = bounds({
  ...initial,
  zone: "Asia/Riyadh",
  range: "Custom",
  start: "2026-12-15T00:00",
  end: "2026-12-18T00:00",
});
const sample = extract("192.0.2.10 example.org");
const withTable = { ...defaults, table: true };
const tableLine = "| table _time src_ip dest_ip action host";
test("Riyadh custom interval renders exact SPL and Discover KQL acceptance examples", () => {
  assert.equal(
    render("Splunk", sample, withTable, riyadh),
    'index=* earliest=12/15/2026:00:00:00 latest=12/18/2026:00:00:00\n("192.0.2.10" OR "example.org")\n' +
      tableLine,
  );
  assert.equal(
    render("Elastic", sample, withTable, riyadh),
    '@timestamp >= "2026-12-14T21:00:00Z" AND @timestamp < "2026-12-17T21:00:00Z"\nAND ("192.0.2.10" OR *example.org*)',
  );
});
test("DST rejects nonexistent times and requires explicit disambiguation", () => {
  const zone = "America/New_York",
    fall = "2026-11-01T01:30";
  assert.throws(() => local("2026-03-08T02:30", zone, ""), /Nonexistent/);
  assert.throws(() => local(fall, zone, ""), /earlier/);
  assert.equal(local(fall, zone, "later") - local(fall, zone, "earlier"), 3600);
  assert.throws(() =>
    bounds({
      ...initial,
      range: "Custom",
      start: "2026-02-01T00:00",
      end: "2026-01-01T00:00",
    }),
  );
});
test("Unrestricted, relative and start-until-now ranges use platform-specific syntax", () => {
  const none = bounds({ ...initial, range: "Unrestricted" });
  assert.equal(none, null);
  assert.doesNotMatch(
    render("Splunk", sample, defaults, none),
    /earliest|latest/,
  );
  assert.doesNotMatch(render("Elastic", sample, defaults, none), /@timestamp/);
  const rel = bounds({ ...initial, range: "15m", moving: true });
  assert.match(
    render("Splunk", sample, defaults, rel),
    /^index=\* earliest=-15m latest=now/,
  );
  assert.match(
    render(
      "Elastic",
      sample,
      defaults,

      rel,
    ),
    /@timestamp >= "now-15m" AND @timestamp < "now"/,
  );
  const from = bounds(
    {
      ...initial,
      zone: "Asia/Riyadh",
      range: "Start until now",
      start: "2026-12-15T00:00",
    },
    1797541200,
  );
  assert.equal(from?.start, 1797282000);
  assert.equal(from?.end, 1797541200);
  assert.match(
    render("Splunk", sample, defaults, from),
    /^index=\* earliest=12\/15\/2026:00:00:00 latest=now/,
  );
  assert.match(render("Elastic", sample, defaults, from), /@timestamp < "now"/);
});
for (const n of [0, 1, 3, 10, 100, 1000, 10000])
  test(
    "All ten split counts with " +
      n +
      " unique selected IOCs preserve membership, order, time and SPL table",
    () => {
      const entries = Array.from(
        { length: n },
        (_, i) => "host" + i + ".example.org",
      );
      const unique = merge([
        ...extract(entries.join("\n")),
        ...extract(entries.slice(0, 3).join("\n")),
        { ...classify("private.local"), off: true },
      ]);
      const selected = unique.filter((x) => !x.off);
      assert.equal(selected.length, n);
      if (n) assert.equal(selected[0].origins.length, 2);
      const t = bounds(
        { ...initial, zone: "UTC", range: "24h", moving: false },
        1797541200,
      );
      for (let k = 1; k <= 10; k++) {
        const groups = split(selected, k);
        assert.equal(groups.length, Math.min(n, k));
        assert.deepEqual(
          groups.flat().map((x) => x.value),
          entries,
        );
        assert.equal(new Set(groups.flat().map((x) => x.value)).size, n);
        for (const [i, group] of groups.entries()) {
          assert.equal(group.length, Math.floor(n / k) + Number(i < n % k));
          const c = withTable;
          const spl = render("Splunk", group, c, t),
            kql = render("Elastic", group, c, t);
          assert.ok(
            spl.startsWith(
              "index=* earliest=12/16/2026:21:00:00 latest=12/17/2026:21:00:00\n(",
            ),
          );
          assert.equal(spl.match(/index=\*/g)?.length, 1);
          assert.ok(spl.endsWith("\n" + tableLine));
          assert.ok(
            kql.startsWith(
              '@timestamp >= "2026-12-16T21:00:00Z" AND @timestamp < "2026-12-17T21:00:00Z"\nAND (',
            ),
          );
          assert.doesNotMatch(kql, /\||table|index=/);
          for (const query of [kql, spl])
            assert.deepEqual(
              query.match(/host\d+\.example\.org/g),
              group.map((x) => x.value),
            );
        }
      }
    },
  );
test("Batch size limits and empty selections", () => {
  const items = Array.from({ length: 100 }, (_, i) => i);
  assert.deepEqual(
    split(items, 3).map((x) => x.length),
    [34, 33, 33],
  );

  for (const n of [0, -1, 2.5, 11, NaN]) assert.throws(() => split(items, n));
  assert.throws(() => render("Splunk", [], defaults, null));
  assert.equal(table(defaults), "");
  assert.throws(() => table({ ...withTable, columns: [] }));
  assert.throws(() => table({ ...withTable, columns: ["host | head 1"] }));
});
test("Only Splunk adds an index scope, and IOC terms stay unfielded", () => {
  assert.equal(
    render("Splunk", sample, defaults, null),
    'index=* ("192.0.2.10" OR "example.org")',
  );
  assert.equal(
    render("Elastic", sample, defaults, null),
    '("192.0.2.10" OR *example.org*)',
  );
});
test("Search literals preserve punctuation and reject unsafe values", () => {
  const punct = classify("https://example.org/A;b?Q=(a,b)&t=OK%2F1");
  for (const p of ["Splunk", "Elastic"] as const) {
    assert.ok(
      render(p, [punct], defaults, null).includes('"' + punct.value + '"'),
    );
    for (const value of ["a*b", "a\nb"])
      assert.throws(() => render(p, [{ ...punct, value }], defaults, null));
    const q = render(
      p,
      [{ ...punct, value: 'a" OR b\\c' }],
      defaults,

      null,
    );
    assert.ok(q.includes('"a\\" OR b\\\\c"'));
  }
});
test("List separators, defanging, URL punctuation, normalization, provenance and derived hosts", () => {
  const rows = extract(
    "8[.]8[.]8[.]8,\t[2001:0DB8::1]:443; Jane.Doe+Test@EXAMPLE.org\n8.8.8.8 hxxps://EXAMPLE[.]org/A,b;C?Token=X%2fZ",
  );
  assert.deepEqual(
    rows.map((x) => x.value),
    [
      "8.8.8.8",
      "2001:db8::1",
      "Jane.Doe+Test@example.org",
      "https://example.org/A,b;C?Token=X%2fZ",
    ],
  );
  assert.deepEqual(rows[0].origins, [
    { line: 1, original: "8[.]8[.]8[.]8" },
    { line: 2, original: "8.8.8.8" },
  ]);
  assert.equal(rows[2].host, "example.org");
  assert.equal(rows[3].host, "example.org");
  assert.equal(
    classify("http://Example.org/a[.]b?q=Foo%2FBar").value,
    "http://example.org/a[.]b?q=Foo%2FBar",
  );
});
test("Mixed logs, quoted CSV, and JSON preserve complete values", () => {
  const url = "https://example.org/A,b;C?X=Y";
  assert.deepEqual(
    extract("src=192.0.2.1 dst=[2001:db8::42]:443 URL=" + url, true).map(
      (x) => x.value,
    ),
    ["192.0.2.1", "2001:db8::42", url],
  );
  const rows = extract('"a,b","' + url + '"\r\n"8.8.8.8","x,y"', false, "csv");
  assert.deepEqual(
    rows.map((x) => x.value),
    ["a,b", url, "8.8.8.8", "x,y"],
  );
  assert.equal(rows[2].origins[0].line, 2);
  const json = extract(
    '{\n"ignore.example.org":"' + url + '",\n"ip":"192.0.2.1"}',
    false,
    "json",
  );
  assert.deepEqual(
    json.map((x) => x.value),
    [url, "192.0.2.1"],
  );
  assert.equal(json[1].origins[0].line, 3);
  assert.throws(() => extract('{"bad":}', false, "json"));
  assert.throws(() => extract("x".repeat(2000001)));
});
test("Address scopes, ambiguous values, suffixes, hash lengths", () => {
  for (const x of ["192.168.1.2", "10.0.0.1", "fc00::1"])
    assert.equal(classify(x).scope, "Private");
  for (const x of [
    "127.0.0.1",
    "::1",
    "192.0.2.5",
    "2001:db8::5",
    "::ffff:127.0.0.1",
    "169.254.1.1",
    "100.64.0.1",
  ])
    assert.equal(classify(x).scope, "Special");
  for (const x of ["999.0.0.1", "g".repeat(32), "[::1]:65536", "1.2.3"])
    assert.equal(classify(x).type, "Invalid");
  for (const x of ["report.pdf", "1.2.3.4", "0".repeat(32)])
    assert.ok(classify(x).issue);
  assert.equal(
    inspect(classify("test.example.co.uk"))["Registrable domain"],
    "example.co.uk",
  );
  for (const [n, type] of [
    [32, "MD5"],
    [40, "SHA-1"],
    [64, "SHA-256"],
    [128, "SHA-512"],
  ] as const) {
    const h = "aBCd".repeat(n / 4),
      row = classify(h);
    assert.equal(row.type, type);
    assert.equal(row.value, h.toLowerCase());
    for (const p of ["Splunk", "Elastic"] as const)
      assert.ok(
        render(p, [row], defaults, null).includes('"' + row.value + '"'),
      );
  }
});
test("UTF-16LE PowerShell argument decoded before optional NUL cleanup", () => {
  const text = "مثال 🙂\0\\x00",
    bytes = Buffer.from(text, "utf16le");
  for (const option of ["-eNc", "-ENCODEDCOMMAND"]) {
    const r = decode(
      "powershell.exe " + option + ' "' + bytes.toString("base64") + '" -Other',
    );
    assert.equal(r.text, text);
    assert.deepEqual(Buffer.from(r.bytes), bytes);
    assert.equal(clean(text, []), text);
    assert.equal(clean(text, ["Remove NUL"]), "مثال 🙂\\x00");
    assert.match(clean(text, ["Show hidden"]), /U\+0000/);
  }
});
test("Encoding round trips, strict failures, hex, percent and bounded nesting", () => {
  for (const e of ["UTF-8", "UTF-16LE", "UTF-16BE"])
    for (const f of ["Base64", "Base64URL", "Hex"]) {
      const text = "📄 中文 Ω";
      assert.equal(
        decode(decode(text, "Encode " + f, e).text, f, e).text,
        text,
      );
    }
  assert.equal(hex(decode("QQ==", "Base64", "ASCII").bytes), "41");
  assert.equal(decode("%E2%9C%93").text, "✓");
  for (const s of ["A", "$$==", "AB==", "AAAA=", "A=A="])
    assert.throws(() => decode(s, "Base64"));
  assert.throws(() => decode("ff", "Hex", "ASCII"));
  assert.throws(() => decode("%zz", "URL"));
  let input = "test";
  for (let i = 0; i < 6; i++) input = btoa(input);
  const result = decode(input, "Auto", "UTF-8", 10);
  assert.equal(result.history.length, 5);
  assert.equal(result.text, btoa("test"));
});
test("External eligibility rejects private, special, internal, and internal email inputs", () => {
  for (const input of [
    "10.1.2.3",
    "[::1]:80",
    "fd00::10",
    "192.0.2.1",
    "https://192.168.1.2/",
    "host.local",
    "foo.internal.example.org",
    "user@host.internal",
  ]) {
    const cards = plan(classify(input), defaults);
    assert.equal(
      cards.some((x) => x.link || x.get),
      false,
      input,
    );
  }
});
test("File checks do not invent signatures or file reports", () => {
  const row = classify("a1bc".repeat(16));
  assert.equal(inspect(row)["Digital signature"], "Unknown");
  assert.equal(
    plan(row, defaults)[0].link,
    "https://www.virustotal.com/gui/file/" + row.value,
  );
  const unsupported = plan(classify("ab12".repeat(32)), defaults);
  assert.match(unsupported[0].status, /Unsupported/);
  assert.ok(!unsupported.some((x) => x.link || x.get));
});
test("Country names and codes are compared against equivalent fields", () => {
  const ip = classify("8.8.8.8");
  const check = (data: Record<string, string>) =>
    summary(ip, [
      {
        name: "IPinfo",
        status: "Live",
        data: { country: "United States", "country code": "US" },
      },
      { name: "GeoJS", status: "Retrieved", data },
    ]);
  assert.doesNotMatch(check({ country: "United States" }), /disagree/);
  assert.doesNotMatch(
    check({ country: "USA", "country code": "US" }),
    /disagree/,
  );
  assert.match(check({ country: "Canada" }), /disagree on country/);
  assert.match(check({ "country code": "CA" }), /disagree on country/);
});
test("IPv6 report links and source data keep provider attribution and uncertainty", () => {
  const v = "2001:4860:4860::8888";
  const ip = classify(v),
    p = plan(ip, defaults);
  assert.deepEqual(
    p.slice(0, 3).map((x) => x.link),
    [
      "https://www.virustotal.com/gui/ip-address/" + v,
      "https://ipinfo.io/" + v,
      "https://www.abuseipdb.com/check/" + v,
    ],
  );
  assert.deepEqual(
    p.filter((x) => x.get).map((x) => x.name),
    [
      "GeoJS",
      "DB-IP Lite",
      "IPinfo",
      "Reverse DNS",
      "VirusTotal · live",
      "AbuseIPDB · live",
    ],
  );
  const data = { country: "United States" };
  const result = summary(ip, [
    { name: "Fixture A", status: "Retrieved", data },
    { name: "Fixture B", status: "Retrieved", data: { country: "Canada" } },
  ]);
  assert.match(result, /disagree/);
  assert.match(result, /Fixture A.*United States/);
  assert.match(result, /Fixture B.*Canada/);
  assert.doesNotMatch(result, /anycast/i);
});
test("RDAP keeps registrars and registrants separate", () => {
  const data = registration({
    events: [
      { eventAction: "registration", eventDate: "2016-01-01T00:00:00Z" },
    ],
    entities: [
      { roles: ["registrar"], handle: "Registry Company" },
      {
        roles: ["registrant"],
        vcardArray: ["vcard", [["fn", {}, "text", "Example Owner"]]],
      },
    ],
    secureDNS: { delegationSigned: false },
  });
  assert.equal(data.registrar, "Registry Company");
  assert.equal(data.registrant, "Example Owner");
  assert.equal(data.DNSSEC, "false");
  assert.ok(+data["Age (days)"] > 0);
});
test("Only eligible domains leave the client, concurrent DNS failure leaves RDAP intact", async (t) => {
  const urls: string[] = [];
  t.mock.method(globalThis, "fetch", async (url: string, o: RequestInit) => {
    urls.push(url);
    assert.equal(o.credentials, "omit");
    assert.equal(o.cache, "no-store");
    assert.equal(o.referrerPolicy, "no-referrer");
    assert.equal(o.redirect, "error");
    assert.equal(o.headers, undefined);
    if (url.startsWith("https://dns.google/"))
      return new Response("", { status: 429 });
    return Response.json({ status: ["active"] });
  });
  const input =
    "https://username:password@www.example.org/private?token=fixture#fragment";
  assert.equal(sensitive(input), true);
  assert.ok(defang(input).startsWith("hxxps://"));
  const cards = plan(classify(input), {
    ...defaults,
    domainLists: false,
    urlLists: false,
    vtLive: false,
  });
  assert.equal(urls.length, 0);
  const results = await Promise.all(
    cards.filter((x) => x.get).map((x) => lookup(x, new AbortController())),
  );
  assert.equal(urls.length, 6);
  assert.ok(
    urls.every((x) =>
      ["rdap.publicinterestregistry.org", "dns.google"].includes(
        new URL(x).hostname,
      ),
    ),
  );
  assert.doesNotMatch(
    JSON.stringify([cards, urls, results]),
    /username|password|private|fixture|fragment|unused-token/,
  );
  assert.ok(results.some((x) => x.status === "Quota exceeded"));
  assert.ok(results.some((x) => x.data?.Status === "active"));
  assert.ok(results.every((x) => x.time));
});
test("Keyless checks never transmit credentials or echo response bodies", async (t) => {
  let status = 401;
  const requests: Array<[string, RequestInit]> = [];
  t.mock.method(globalThis, "fetch", async (url: string, o: RequestInit) => {
    requests.push([url, o]);
    return Response.json({ echo: "fixture" }, { status });
  });
  const p = plan(classify("8.8.8.8"), defaults).find(
    (x) => x.name === "GeoJS",
  )!;
  for (const [code, state] of [
    [401, "Authentication failed"],
    [403, "Authentication failed"],
    [404, "No report"],
    [429, "Quota exceeded"],
    [500, "Unavailable"],
    [200, "Unavailable"],
  ] as const) {
    status = code;
    const r = await lookup(p, new AbortController());
    assert.equal(r.status, state);
    assert.doesNotMatch(JSON.stringify(r), /fixture/);
  }
  assert.equal(requests.length, 6);
  for (const [url, opts] of requests) {
    assert.equal(url, "https://get.geojs.io/v1/ip/geo/8.8.8.8.json");
    assert.equal(opts.credentials, "omit");
    assert.equal(opts.headers, undefined);
  }
});
test("Only legacy provider opt-outs survive a reload", () => {
  const c = sessionDefaults(
    '{"dns":false,"ipinfo":false,"theme":"Light","siem":"Elastic","count":4,"lite":true,"table":true,"columns":["unknown"]}',
  );
  assert.deepEqual(c, {
    ...defaults,
    dns: false,
    certs: false,
    forumSpam: false,
    ipinfo: false,
    ipinfoLive: false,
    vtLive: false,
    circlLive: false,
    abuseLive: false,
  });
  assert.equal(sessionDefaults('{"geo":false}').ipinfoLive, false);
  assert.equal(sessionDefaults('{"ipinfoLive":false}').ipinfoLive, false);
  assert.equal(sessionDefaults(null).ipinfoLive, true);
  assert.equal(sessionDefaults('{"dns":false}').vtLive, false);
  assert.equal(sessionDefaults('{"hashLists":false}').vtLive, false);
  for (const key of ["vtLive", "hashLists", "circlLive", "circl", "vt"])
    assert.equal(
      sessionDefaults(JSON.stringify({ [key]: false })).circlLive,
      false,
    );
  assert.equal(sessionDefaults('{"ipsum":false}').abuseLive, false);
});
test("Malformed settings cannot override controls", () => {
  for (const value of [
    null,
    "{}",
    "broken",
    "[]",
    "null",
    '{"dns":"false","token":"x","__proto__":{},"index":"hidden"}',
  ])
    assert.deepEqual(sessionDefaults(value), defaults);
});
test("Every relative preset is a fixed inclusive-exclusive interval unless moving is selected", () => {
  const now = 1800000000;
  for (const [range, seconds] of Object.entries({
    "15m": 900,
    "1h": 3600,
    "6h": 21600,
    "12h": 43200,
    "24h": 86400,
    "3d": 259200,
    "7d": 604800,
    "30d": 2592000,
    "90d": 7776000,
  })) {
    const t = bounds({ ...initial, range, moving: false }, now);
    assert.equal(t?.start, now - seconds);
    assert.equal(t?.end, now);
    assert.equal(t?.moving, false);
  }
});
test("Email and SHA-512 are always quoted", () => {
  const rows = extract("user@example.org " + "abcd".repeat(32));
  for (const p of ["Splunk", "Elastic"] as const)
    assert.equal(
      render(p, rows, defaults, null),
      (p === "Splunk" ? "index=* " : "") +
        '("user@example.org" OR "' +
        "abcd".repeat(32) +
        '")',
    );
});
test("A disabled source never schedules a request, public input requires explicit lookup", () => {
  const c = {
    ...defaults,
    dns: false,
    rdap: false,
    geo: false,
    database: false,
    domainLists: false,
    urlLists: false,
    hashLists: false,
    circlLive: false,
    ipinfo: false,
    ipinfoLive: false,
    vtLive: false,
    abuseLive: false,
    ipsum: false,
  };
  for (const value of [
    "8.8.8.8",
    "www.example.org",
    "https://www.example.org/About",
    "ab12".repeat(16),
  ]) {
    const plans = plan(classify(value), c);
    assert.ok(!plans.some((p) => p.get));
    assert.ok(!plans.some((p) => p.link?.includes("/About")));
  }
});
test("Lookup propagates cancellation to the adapter and isolates a provider failure", async () => {
  const ctrl = new AbortController();
  const pending = lookup(
    {
      name: "Fixture",
      status: "Loading",
      get: (signal) =>
        new Promise((_, reject) =>
          signal.addEventListener("abort", () => reject(signal.reason), {
            once: true,
          }),
        ),
    },
    ctrl,
  );
  ctrl.abort();
  const result = await pending;
  assert.equal(result.status, "Unavailable");
  assert.equal(result.data, undefined);
});
test("Provider planning blocks embedded private addresses, internal hosts, filenames and internal email", () => {
  for (const raw of [
    "192.168.0.1.nip.io",
    "http://localhost/session",
    "https://internal.example.org/x",
    "user@host.internal",
    "image.jpg",
    "secret-value.example.com",
    "https://[::1]:8443/",
  ]) {
    const cards = plan(classify(raw), defaults);
    assert.ok(
      cards.every((x) => !x.link && !x.get),
      raw,
    );
  }
});
test("Explicit ports and path punctuation survive normalization", () => {
  assert.equal(
    classify("hxxps[:]//EXAMPLE[.]ORG:443/a[.]b#X").value,
    "https://example.org:443/a[.]b#X",
  );
  assert.equal(extract('"whole,field"').length, 1);
});

test("Invalid registration dates are ignored without losing valid registry facts", () => {
  const facts = registration({
    events: [
      null,
      { eventAction: "registration", eventDate: { bad: true } },
      { eventAction: "expiration", eventDate: "n/a" },
      { eventAction: "last changed", eventDate: "2025-01-03T00:00:00Z" },
    ],
  });
  assert.deepEqual(facts, { "last changed": "2025-01-03T00:00:00Z" });
});
