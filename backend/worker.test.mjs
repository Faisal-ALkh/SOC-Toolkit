import test from "node:test";
import assert from "node:assert/strict";
import worker from "./worker.mjs";
import { reserve, pause } from "./limiter.mjs";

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

const digest = "abcd".repeat(8);
const endpoint = "https://example.org/v1/forum-spam";
function forumClient() {
  const state = {};
  const env = {
    VT_API_KEY: token,
    RATE_LIMITER: {
      getByName(name) {
        assert.equal(name, "forum-spam");
        return {
          reserve(key, slots) {
            assert.equal(key, name);
            return reserve(state, key, slots, Date.now());
          },
          pause(slot, reason, until) {
            pause(state, slot, reason, until);
          },
        };
      },
    },
  };
  const post = (body = digest, options = {}, path = endpoint, bindings = env) =>
    worker.fetch(
      new Request(path, {
        method: "POST",
        headers: {
          Origin: origin,
          "Content-Type": "text/plain",
          "Content-Length": String(body.length),
          ...options,
        },
        body,
      }),
      bindings,
    );
  return { post, state };
}

test("Forum spam accepts only exact lowercase email digests from the site and fails closed without a budget", async (t) => {
  const f = t.mock.method(globalThis, "fetch", async () => Response.json({}));
  const { post, state } = forumClient();
  for (const bad of [
    digest.toUpperCase(),
    digest + "0",
    digest.slice(1),
    digest.slice(1) + "\n",
    digest.slice(1) + "@",
    "test@example.invalid",
    "g".repeat(32),
  ]) {
    assert.equal((await post(bad)).status, 400);
  }
  assert.equal((await post(digest, { "Content-Length": "31" })).status, 400);
  assert.equal(
    (await post(digest, { "Content-Encoding": "gzip" })).status,
    400,
  );
  assert.equal(
    (await post(digest, { Origin: "https://other.example.org" })).status,
    403,
  );
  assert.equal(
    (await post(digest, { "Content-Type": "application/json" })).status,
    415,
  );
  assert.equal((await post(digest, {}, endpoint + "?value=test")).status, 404);
  assert.equal((await post(digest, {}, endpoint, {})).status, 503);
  assert.equal(
    (
      await worker.fetch(
        new Request(endpoint, { headers: { Origin: origin } }),
        {},
      )
    ).status,
    405,
  );
  assert.deepEqual(state, {});
  assert.equal(f.mock.callCount(), 0);
});

test("Forum spam uses hash-only HTTPS POST and returns a small, nonidentifying summary", async (t) => {
  const { post, state } = forumClient();
  const f = t.mock.method(globalThis, "fetch", async (target, opts) => {
    assert.equal(target, "https://api.stopforumspam.org/api");
    assert.equal(opts.method, "POST");
    assert.equal(opts.redirect, "error");
    assert.equal(opts.body, "emailhash=" + digest + "&json=1");
    assert.deepEqual(opts.headers, {
      "Content-Type": "application/x-www-form-urlencoded",
      Accept: "application/json",
    });
    return Response.json({
      success: 1,
      debug: token,
      emailhash: {
        value: digest.toUpperCase(),
        appears: 1,
        frequency: 4,
        lastseen: "2024-05-06 19:20:11",
        debug: digest,
      },
    });
  });
  const r = await post();
  assert.equal(r.status, 200);
  assert.equal(r.headers.get("Cache-Control"), "no-store");
  assert.equal(r.headers.get("Access-Control-Allow-Origin"), origin);
  assert.deepEqual(await r.json(), {
    reported: true,
    count: 4,
    lastSeen: "2024-05-06",
  });
  assert.equal(f.mock.callCount(), 1);
  assert.ok(!JSON.stringify(state).includes(digest));
});

test("Forum spam distinguishes misses, invalid dates, mismatches, oversize data and outages", async (t) => {
  const { post } = forumClient();
  const negative = { value: digest, appears: 0, frequency: 0 };
  const reply = (extra) =>
    Response.json({ success: 1, emailhash: { ...negative, ...extra } });
  let response = reply({ lastseen: "2023-01-02 00:00:00" });
  t.mock.method(globalThis, "fetch", async () => response);
  assert.deepEqual(await (await post()).json(), { reported: false, count: 0 });
  for (const date of ["2024-02-31 00:00:00", "9999-01-01 12:00:00", digest]) {
    response = reply({ appears: 1, frequency: 2, lastseen: date });
    assert.deepEqual(await (await post()).json(), { reported: true, count: 2 });
  }
  for (response of [
    reply({ value: "a".repeat(32) }),
    reply({ value: null }),
    reply({ frequency: -1 }),
    reply({ appears: 1 }),
    reply({ appears: 2 }),
    reply({ frequency: 4 }),
    reply({ frequency: "0" }),
    Response.json({ success: 0, emailhash: negative }),
    Response.json({ success: 1, error: token, emailhash: negative }),
    reply({ extra: "x".repeat(8193) }),
    new Response(token),
    new Response(token, { status: 503 }),
    new Response(null, { status: 204 }),
  ]) {
    const r = await post();
    assert.equal(r.status, 502);
    assert.equal(await r.text(), "");
  }
});

test("Forum spam honors Retry-After for everyone and prevents fan-out while paused", async (t) => {
  const { post, state } = forumClient();
  const f = t.mock.method(
    globalThis,
    "fetch",
    async () =>
      new Response(token, { status: 429, headers: { "Retry-After": "120" } }),
  );
  const before = Date.now();
  const limit = await post();
  assert.equal(limit.status, 429);
  assert.equal(await limit.text(), "");
  assert.ok(state.until >= before + 120000);
  assert.equal((await post("1".repeat(32))).status, 429);
  assert.equal(f.mock.callCount(), 1);
});

test("Forum spam budget caps bursts and the rolling day without retaining identifiers", () => {
  const state = {};
  const hour = 3600000;
  const t = Date.UTC(2025, 0, 1);
  const take = (ms) => reserve(state, "forum-spam", [0], t + ms).status;
  for (let i = 0; i < 30; i++) assert.equal(take(0), "ok");
  assert.equal(take(59999), "limited");
  for (let i = 30; i < 20000; i++)
    assert.equal(take(Math.floor(i / 30) * 60000), "ok");
  assert.equal(take(23 * hour), "limited");
  assert.equal(take(24 * hour), "limited");
  assert.equal(take(25 * hour), "ok");
  assert.ok(state.recent.length <= 30);
  assert.ok(state.hours.length <= 25);
});
