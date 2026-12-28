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
