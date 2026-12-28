import { test } from "node:test";
import assert from "node:assert/strict";
import { gzipSync } from "node:zlib";
import { createHash } from "node:crypto";
import { observation, parseObservations } from "../src/observations";
import { feedKey } from "../src/feedKey";
import { classify } from "../src/ioc";
import { defaults } from "../src/config";
import { plan } from "../src/providers";

const digest = (s: string) => createHash("sha256").update(s).digest("base64");
const host = "example.org";
const url = "https://example.org/Paper";
const date = new Date().toISOString();
function snapshot(kind: string, line: string) {
  return (
    JSON.stringify({ kind, version: 1, date, count: 1 }) + "\n" + line + "\n"
  );
}
test("Full URLs preserve path case, ports, query ordering and scheme, independent of the domain list", () => {
  assert.equal(feedKey("url", "https://EXAMPLE.ORG:443/Paper"), url);
  for (const other of [
    url + "/",
    url.toLowerCase(),
    "http://example.org/Paper",
    "https://example.org:8443/Paper",
    url + "?a=1",
  ])
    assert.notEqual(feedKey("url", other), url);
  assert.notEqual(
    feedKey("url", url + "?a=1&b=2"),
    feedKey("url", url + "?b=2&a=1"),
  );
  for (const s of [
    url + "#secret",
    "https://user:pass@example.org/",
    "file:///tmp/example",
    "example.org",
  ])
    assert.equal(feedKey("url", s), undefined);
  assert.equal(feedKey("domain", "ExAmPle.Org."), host);
  assert.equal(feedKey("domain", url), undefined);
});
test("Query planner only checks full eligible URLs on request and separates hash coverage", () => {
  const names = (s: string, full = false) =>
    plan(classify(s), defaults, full)
      .filter((x) => x.get)
      .map((x) => x.name);
  assert.ok(!names(url).includes("Phishing.Database"));
  assert.ok(names(url, true).includes("Phishing.Database"));
  assert.ok(names(url, true).includes("HaGeZi TIF Mini"));
  for (const s of [
    url + "#secret",
    url + "?token=secret",
    "https://a:b@example.org/p",
  ]) {
    assert.ok(!names(s, true).includes("Phishing.Database"));
    assert.ok(!names(s, true).includes("TweetFeed · URL"));
  }
  assert.deepEqual(names("http://127.0.0.1/a", true), []);
  for (const n of [32, 64])
    assert.deepEqual(names("ab12".repeat(n / 4)), [
      "ESET Research",
      "TweetFeed · file",
      "CIRCL hashlookup",
      "VirusTotal · live",
    ]);
  assert.deepEqual(names("ab12".repeat(10)), ["ESET Research", "CIRCL hashlookup", "VirusTotal · live"]);
  assert.deepEqual(names("ab12".repeat(32)), []);
});
test("Reject mismatched, incomplete, malformed and duplicate snapshot records", () => {
  const key = digest(url);
  const file = snapshot("url", key + "2026-01-01#Fixture");
  assert.equal(parseObservations("url", file).entries.size, 1);
  assert.throws(() => parseObservations("domain", file));
  for (const s of [
    file.trimEnd(),
    file.replace(key, "bad"),
    file.replace("Fixture", "<tag>"),
    file + file,
    file.replace('"count":1', '"count":2'),
  ])
    assert.throws(() => parseObservations("url", s));
});
test("Only common files are fetched. Positive matches retain date and tags. No match on a different path", async (t) => {
  const calls: string[] = [];
  const fileHash = "a1b2".repeat(16);
  const fixtures: Record<string, string> = {
    phishing: url,
    url,
    domain: host,
    file: fileHash,
  };
  t.mock.method(
    globalThis,
    "fetch",
    async (path: string, opts: RequestInit) => {
      const kind = path.split("/").at(-1)!.split(".")[0];
      calls.push(path);
      assert.equal(opts.mode, "same-origin");
      assert.equal(opts.redirect, "error");
      assert.equal(opts.credentials, "omit");
      return new Response(
        gzipSync(
          snapshot(
            kind,
            digest(fixtures[kind]) +
              (kind === "phishing" ? "" : "2026-11-01#Fixture"),
          ),
        ),
      );
    },
  );
  const signal = new AbortController().signal;
  for (const k of ["domain", "file", "phishing", "url"] as const) {
    const result = await observation(k, fixtures[k], signal);
    assert.match(result["List check"], /^Exact/);
    if (k !== "phishing") assert.equal(result["Reported tags"], "#Fixture");
  }
  assert.match(
    (await observation("url", url + "s", signal))["List check"],
    /^No match/,
  );
  assert.deepEqual(
    calls,
    ["domain", "file", "phishing", "url"].map(
      (k) => "/SOC-Toolkit/network/" + k + ".idx",
    ),
  );
  const ctrl = new AbortController();
  ctrl.abort();
  await assert.rejects(observation("url", url, ctrl.signal));
});
