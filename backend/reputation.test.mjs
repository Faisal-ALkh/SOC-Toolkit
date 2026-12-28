import test from "node:test";
import assert from "node:assert/strict";
const endpoint = "https://soc.example.org/v1/reputation";
const origin = "https://faisal-alkh.github.io";
const env = { VT_API_KEY: "vt-fixture", ABUSEIPDB_API_KEY: "abuse-fixture" };
const sample = { type: "IPv4", value: "8.8.8.8", vt: true, abuse: true };
const report = (type, id) => ({
  type,
  id,
  attributes: {
    last_analysis_stats: {
      malicious: 2,
      suspicious: 1,
      undetected: 14,
      harmless: 38,
    },
    last_analysis_date: 1700000000,
  },
});
const expected = {
  status: "ok",
  malicious: 2,
  suspicious: 1,
  total: 55,
  date: 1700000000,
};
async function fresh(t, responder) {
  const worker = (
    await import("./worker.mjs?case=" + encodeURIComponent(t.name))
  ).default;
  const f = t.mock.method(globalThis, "fetch", responder);
  async function post(payload, site = origin) {
    const body = JSON.stringify(payload);
    const headers = {
      Origin: site,
      "Content-Type": "text/plain",
      "Content-Length": String(body.length),
    };
    return worker.fetch(
      new Request(endpoint, { method: "POST", headers, body }),
      env,
    );
  }
  return { post, f };
}
test("Reputation validates the exact input, scope, origin and selected providers before fetch", async (t) => {
  const { post, f } = await fresh(t, () => {
    throw Error("should not call");
  });
  assert.equal((await post(sample, "https://example.org")).status, 403);
  for (const changes of [
    { value: "10.0.0.2" },
    { value: "1.1.1.1?test=true" },
    { type: "IPv6", value: "2001:db8::1" },
    { type: "Domain", value: "example.org" },
    { type: "MD5", value: "a".repeat(32) },
    { type: "MD5", value: "a".repeat(31), abuse: false },
    { vt: 1 },
    { abuse: false, vt: false },
    { extra: "forbidden" },
    { type: "URL", value: "https://example.com", abuse: false },
  ]) {
    assert.equal((await post({ ...sample, ...changes })).status, 400);
  }
  for (const value of [
    "localhost",
    "secrets.example.org",
    "a.b.internal",
    "192.168.0.1.example.org",
    "a../b.com",
    "u:a@site.com",
    "t.internal.example.org",
    "example.org?x=y",
    "127.0.0.1",
    "intranet.example.org",
  ]) {
    assert.equal(
      (await post({ ...sample, type: "Domain", value, abuse: false })).status,
      400,
      value,
    );
  }
  assert.equal(f.mock.callCount(), 0);
});
test("Authenticated reputation replies are reduced to verified numbers for each provider", async (t) => {
  const { post, f } = await fresh(t, async (url, opts) => {
    assert.equal(opts.redirect, "error");
    assert.equal(opts.body, undefined);
    if (url === "https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8") {
      assert.deepEqual(opts.headers, {
        Accept: "application/json",
        "x-apikey": env.VT_API_KEY,
      });
      return Response.json({
        data: report("ip_address", sample.value),
        debug: env.VT_API_KEY,
      });
    }
    assert.equal(
      url,
      "https://api.abuseipdb.com/api/v2/check?ipAddress=8.8.8.8&maxAgeInDays=90",
    );
    assert.deepEqual(opts.headers, {
      Accept: "application/json",
      Key: env.ABUSEIPDB_API_KEY,
    });
    return Response.json({
      data: {
        ipAddress: sample.value,
        abuseConfidenceScore: 5,
        totalReports: 62,
        reports: [env.ABUSEIPDB_API_KEY],
      },
    });
  });
  const r = await post(sample);
  assert.equal(r.headers.get("Cache-Control"), "no-store");
  assert.deepEqual(await r.json(), {
    vt: expected,
    abuse: { status: "ok", score: 5, reports: 62, days: 90 },
  });
  assert.equal(f.mock.callCount(), 2);
  const only = await post({ ...sample, vt: false });
  assert.deepEqual(Object.keys(await only.json()), ["abuse"]);
  assert.equal(f.mock.callCount(), 3);
});
test("File lookups match MD5, SHA-1 or SHA-256 and domain lookups match the name", async (t) => {
  const { post, f } = await fresh(t, async (url) => {
    const id = url.split("/").at(-1);
    if (url === "https://www.virustotal.com/api/v3/domains/example.org")
      return Response.json({ data: report("domain", id) });
    assert.equal(url, "https://www.virustotal.com/api/v3/files/" + id);
    const data = report("file", "a".repeat(64));
    data.attributes.md5 = "a".repeat(32);
    data.attributes.sha1 = "a".repeat(40);
    return Response.json({ data });
  });
  for (const [type, value] of [
    ["Domain", "example.org"],
    ["MD5", "a".repeat(32)],
    ["SHA-1", "a".repeat(40)],
    ["SHA-256", "a".repeat(64)],
  ])
    assert.deepEqual(
      await (await post({ type, value, vt: true, abuse: false })).json(),
      { vt: expected },
    );
  assert.deepEqual(await (await post({ ...sample, abuse: false })).json(), {
    vt: { status: "limited" },
  });
  assert.equal(f.mock.callCount(), 4);
});
test("IP context only carries the organization, public certificate name and observation time", async (t) => {
  const data = report("ip_address", sample.value);
  const { post } = await fresh(t, async () => Response.json({ data }));
  const query = async () =>
    (await (await post({ ...sample, abuse: false })).json()).vt;
  Object.assign(data.attributes, {
    whois:
      "Organization: Example (EX)\r\nOrgName: Example Company, Inc.\r\nAbuseEmail: avoid@example.org",
    last_https_certificate: {
      subject: { CN: "*.EXAMPLE.ORG", O: "Do not include" },
    },
    last_https_certificate_date: 1700000000,
  });
  assert.deepEqual(await query(), {
    ...expected,
    organization: "Example Company, Inc.",
    certificate: "*.example.org",
    observed: 1700000000,
  });
  data.attributes.whois =
    "organisation: ORG-EXAMPLE-RIPE\norg-name: Example ISP";
  data.attributes.last_https_certificate.subject.CN =
    "https://bad.example.org?q=1";
  assert.deepEqual(await query(), { ...expected, organization: "Example ISP" });
  data.attributes.whois = "OrgName: " + env.VT_API_KEY;
  data.attributes.last_https_certificate.subject.CN =
    env.VT_API_KEY + ".example.org";
  assert.deepEqual(await query(), expected);
});
test("Quota, no report, mismatched identities and exceptions never become zero scores", async (t) => {
  const replies = [
    Response.json({ data: report("ip_address", "1.1.1.1") }),
    Response.json({
      data: {
        ipAddress: sample.value,
        abuseConfidenceScore: 101,
        totalReports: 1,
      },
    }),
    new Response(null, { status: 404 }),
    new Response(env.ABUSEIPDB_API_KEY, { status: 429 }),
    new Response(env.VT_API_KEY, { status: 403 }),
  ];
  const { post, f } = await fresh(t, async () => replies.shift());
  const check = async (v, a) =>
    assert.deepEqual(await (await post(sample)).json(), {
      vt: { status: v },
      abuse: { status: a },
    });
  await check("unavailable", "unavailable");
  await check("unknown", "limited");
  await check("unavailable", "limited");
  assert.equal(f.mock.callCount(), 5);
});
