import test from "node:test";
import assert from "node:assert/strict";
import worker from "./worker.mjs";

const origin = "https://faisal-alkh.github.io";
const url = "https://example.org/v1/ipinfo";
const token = "mock-value";
function check(ip, options = {}, target = url) {
  const headers = {
    Origin: origin,
    "Content-Type": "text/plain",
    "Content-Length": String(ip.length),
    ...options,
  };
  return worker.fetch(
    new Request(target, { method: "POST", headers, body: ip }),
    { IPINFO_API_KEY: token },
  );
}
test("Worker rejects invalid requests before contacting a provider", async (t) => {
  const f = t.mock.method(
    globalThis,
    "fetch",
    async () => new Response(null, { status: 500 }),
  );
  for (const ip of [
    "127.1.1.1",
    "0.0.0.0",
    "10.0.0.1",
    "169.254.1.1",
    "172.17.0.1",
    "100.64.1.2",
    "100.127.0.9",
    "192.168.0.1",
    "192.0.2.10",
    "198.18.1.1",
    "224.0.0.9",
    "203.0.113.5",
    "::1",
    "fe80::1",
    "fc00::4",
    "::ffff:101:101",
    "2001:db8::1",
    "2001::1",
    "2002:abcd::1",
    "3fff:fff::1",
    "2001:01ff::2",
    "2620:4f:8000::1",
    "999.0.0.1",
    "1.2.3.256",
    "8.8.8.8\n",
    "8.8.8.8/",
    "01.2.3.4",
    "8.8.8.8?",
    "example.org",
    "2001:1234:::",
    "1".repeat(40),
  ])
    assert.equal((await check(ip)).status, 400, ip);
  const ip = "8.8.8.8";
  assert.equal(
    (await check(ip, { Origin: "https://example.org" })).status,
    403,
  );
  assert.equal((await check(ip, {}, url + "?target=other")).status, 404);
  assert.equal(
    (await check(ip, { "Content-Type": "application/json" })).status,
    415,
  );
  assert.equal(
    (await worker.fetch(new Request(url, { headers: { Origin: origin } }), {}))
      .status,
    405,
  );
  assert.equal(f.mock.callCount(), 0);
});
test("Worker only returns matching Lite fields and uses fixed HTTPS destination", async (t) => {
  t.mock.method(globalThis, "fetch", async (endpoint, opts) => {
    const ip = endpoint.split("/").at(-1);
    assert.equal(endpoint, "https://api.ipinfo.io/lite/" + ip);
    assert.equal(opts.redirect, "error");
    assert.equal(opts.headers.Authorization, "Bearer " + token);
    return Response.json({
      ip,
      asn: "AS15169",
      as_name: token,
      debug: token,
      city: "test",
      country: "United States",
    });
  });
  for (const ip of ["8.8.8.8", "2001:4860:4860::8888"]) {
    const r = await check(ip);
    assert.equal(r.status, 200);
    assert.equal(r.headers.get("Access-Control-Allow-Origin"), origin);
    assert.equal(r.headers.get("Cache-Control"), "no-store");
    assert.deepEqual(await r.json(), {
      ip,
      asn: "AS15169",
      country: "United States",
    });
  }
});
test("Worker suppresses upstream errors and mismatched data", async (t) => {
  const responses = [
    Response.json({ ip: "1.1.1.1" }),
    new Response(token, { status: 403 }),
    new Response(token),
  ];
  t.mock.method(globalThis, "fetch", async () => responses.pop());
  for (let i = 0; i < 3; i++) {
    const r = await check("8.8.8.8");
    assert.equal(r.status, 502);
    assert.equal(await r.text(), "");
  }
});

const circlUrl = "https://example.org/v1/circl";
const fileLookup = (type, value) =>
  check(JSON.stringify({ type, value }), {}, circlUrl);
test("CIRCL accepts only known digest formats and sends no credentials", async (t) => {
  const mock = t.mock.method(globalThis, "fetch", async (target, opts) => {
    const digest = target.split("/").at(-1);
    const type = { 32: "MD5", 40: "SHA-1", 64: "SHA-256" }[digest.length];
    assert.equal(
      target,
      "https://hashlookup.circl.lu/lookup/" +
        type.replace("-", "").toLowerCase() +
        "/" +
        digest,
    );
    assert.equal(opts.redirect, "error");
    assert.deepEqual(opts.headers, { Accept: "application/json" });
    return Response.json({
      [type]: digest.toUpperCase(),
      FileName: "folder/fixture.exe",
      FileSize: 0,
      "hashlookup:trust": 50,
      source: "NSRL",
      ProductCode: {
        ProductName: "Example",
        ProductVersion: "1",
        private: "ignore",
      },
      debug: token,
      parents: [{ source: "ignore" }],
    });
  });
  for (const [type, value] of [
    ["IP", "8.8.8.8"],
    ["Domain", "example.org"],
    ["SHA-512", "a".repeat(128)],
    ["MD5", "a".repeat(40)],
    ["SHA-1", "../"],
  ])
    assert.equal((await fileLookup(type, value)).status, 400);
  assert.equal(
    (await check("{}", { Origin: "https://example.org" }, circlUrl)).status,
    403,
  );
  assert.equal(mock.mock.callCount(), 0);
  for (const [type, n] of [
    ["MD5", 32],
    ["SHA-1", 40],
    ["SHA-256", 64],
  ]) {
    const value = "a".repeat(n),
      r = await fileLookup(type, value);
    assert.equal(r.status, 200);
    assert.equal(r.headers.get("Cache-Control"), "no-store");
    assert.equal(r.headers.get("Access-Control-Allow-Origin"), origin);
    assert.deepEqual(await r.json(), {
      [type]: value,
      FileName: "fixture.exe",
      FileSize: "0",
      "hashlookup:trust": 50,
      source: "NSRL",
      ProductCode: { ProductName: "Example", ProductVersion: "1" },
    });
  }
  assert.equal(mock.mock.callCount(), 3);
});
test("CIRCL distinguishes a confirmed miss, mismatch, quota and provider failure", async (t) => {
  const value = "1".repeat(64);
  let response;
  t.mock.method(globalThis, "fetch", async () => response);
  for (const [status, body, expected] of [
    [404, { query: value }, 404],
    [404, {}, 502],
    [429, {}, 429],
    [200, { "SHA-256": "b".repeat(64) }, 502],
    [503, {}, 502],
  ]) {
    response = Response.json(body, { status });
    const result = await fileLookup("SHA-256", value);
    assert.equal(result.status, expected);
    assert.equal(await result.text(), "");
  }
});
