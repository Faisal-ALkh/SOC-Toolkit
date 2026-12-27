import { test } from "node:test";
import assert from "node:assert/strict";
import { hashEvidence } from "../src/hashes";

const fixture = {
  version: 1,
  commit: "bc".repeat(20),
  date: "2025-01-02T03:04:05.000Z",
  hashes: {
    md5: ["ab".repeat(16)],
    sha1: ["cd".repeat(20)],
    sha256: ["ef".repeat(32)],
  },
};

test("ESET checks select an algorithm, require exact matches and never disclose hashes", async (t) => {
  const { signal } = new AbortController();
  t.mock.method(globalThis, "fetch", async (url: string, init: RequestInit) => {
    assert.equal(url, "/SOC-Toolkit/network/hashes.json");
    assert.deepEqual(init, {
      signal,
      mode: "same-origin",
      credentials: "omit",
      referrerPolicy: "no-referrer",
      redirect: "error",
      cache: "no-cache",
    });
    return Response.json(fixture);
  });
  for (const [label, digest] of [
    ["MD5", fixture.hashes.md5[0]],
    ["SHA-1", fixture.hashes.sha1[0]],
    ["SHA-256", fixture.hashes.sha256[0]],
  ]) {
    const hit = await hashEvidence(digest.toUpperCase(), signal);
    assert.equal(hit.Algorithm, label);
    assert.match(hit["List check"], /Exact match/);
    assert.equal(hit["Source date"], fixture.date);
    assert.equal(hit["Source commit"], fixture.commit);
    assert.match(hit.Attribution, /ESET/);
    const miss = await hashEvidence("0" + digest.slice(1), signal);
    assert.match(miss["List check"], /No match/);
    assert.doesNotMatch(miss["List check"], /safe|clean/i);
  }
});

test("Unsupported, malformed and cancelled hash requests never fetch", async (t) => {
  const fetches = t.mock.method(globalThis, "fetch", async () =>
    Response.json(fixture),
  );
  for (const digest of [
    "",
    "a".repeat(128),
    "g".repeat(64),
    "abcd",
    "a".repeat(31) + "\n",
  ]) {
    await assert.rejects(
      hashEvidence(digest, new AbortController().signal),
      /Unsupported/,
    );
  }
  await assert.rejects(
    hashEvidence(fixture.hashes.md5[0], AbortSignal.abort()),
    { name: "AbortError" },
  );
  assert.equal(fetches.mock.callCount(), 0);
});

test("Damaged or unavailable hash data never yields a negative match", async (t) => {
  let response: Response;
  t.mock.method(globalThis, "fetch", async () => response);
  for (response of [
    new Response(null, { status: 503 }),
    new Response("x".repeat(5_000_001)),
    Response.json({ ...fixture, version: 2 }),
    Response.json({ ...fixture, date: "not a date" }),
    Response.json({ ...fixture, commit: "invalid" }),
    Response.json({ ...fixture, hashes: { md5: [] } }),
    Response.json({ ...fixture, hashes: { md5: fixture.hashes.sha1 } }),
    Response.json({ ...fixture, hashes: { md5: ["z".repeat(32)] } }),
  ])
    await assert.rejects(
      hashEvidence(fixture.hashes.md5[0], new AbortController().signal),
      /Unavailable/,
    );
});
