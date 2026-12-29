import { createHash } from "node:crypto";
import { gzipSync } from "node:zlib";
import { test } from "node:test";
import assert from "node:assert/strict";
import { parseMailHistory, mailHistory } from "../src/mailHistory";

const day = (days = 0) => new Date(Date.now() - 86400000 * days).toISOString();
const now = day();
const host = "example.org";
const digest = (s: string) => createHash("sha256").update(s).digest("base64");
const key = digest(host);
const phishing = "mail-phishing";
const tweet = "mail-tweetfeed";
function file(kind: string, lines: string[], date = now) {
  return [
    JSON.stringify({ kind, date, version: 1, count: lines.length }),
    ...lines.sort(),
    "",
  ].join("\n");
}

test("Reject wrong source, invalid dates, oversized counts and untrusted tags", () => {
  const s = file(tweet, [key + "3 " + now.slice(0, 10) + "#Fixture"]);
  assert.equal(parseMailHistory(tweet, s).entries.get(key)?.count, 3);
  for (const candidate of [
    s.trimEnd(),
    s.replace(tweet, phishing),
    s.replace("#Fixture", "#<script>"),
    s.replace("3 " + now.slice(0, 10), "3 2022-02-31"),
    s.replace("3 " + now.slice(0, 10), "3 2100-01-01"),
    s.replace('"count":1', '"count":2'),
    file(tweet, [key + "0 2020-01-01"]),
    file(tweet, [key + "250001 2020-01-01"]),
    file(tweet, [key + "1 2020-01-01", key + "1 2020-01-01"]),
    file(tweet, [key + "1"]),
    file(tweet, [key + "1 2020-01-01"], day(-1)),
  ])
    assert.throws(() => parseMailHistory(tweet, candidate));
  assert.throws(() =>
    parseMailHistory(phishing, file(phishing, [key + "1 2020-01-01"])),
  );
});

test("URL host matches stay local, preserve dated labels and distinguish missing feeds, old reports, and exact scope", async (t) => {
  const calls: string[] = [];
  const fixtures = new Map<string, string>();
  t.mock.method(
    globalThis,
    "fetch",
    async (path: string, opts: RequestInit) => {
      calls.push(path);
      assert.equal(opts.mode, "same-origin");
      assert.equal(opts.credentials, "omit");
      assert.equal(opts.redirect, "error");
      assert.equal(opts.referrerPolicy, "no-referrer");
      const kind = path.split("/").at(-1)!.split(".")[0];
      const data = fixtures.get(kind);
      return data
        ? new Response(gzipSync(data))
        : new Response(null, { status: 404 });
    },
  );
  const ctrl = new AbortController();
  const run = (domain: string) => mailHistory(domain, ctrl.signal);
  await assert.rejects(run("analyst@example.org"), /Invalid indicator/);
  assert.equal(calls.length, 0);
  await assert.rejects(run(host), /Unavailable/);
  const old = digest("other.example.org");
  fixtures.set(
    tweet,
    file(tweet, [
      key + "2 " + now.slice(0, 10) + "#Campaign #URL",
      old + "3 " + day(60).slice(0, 10) + "#History",
    ]),
  );
  const partial = await run("new.example.org");
  assert.match(partial["URL history"], /partial coverage/);
  assert.equal(partial["Phishing.Database"], "Unavailable");
  fixtures.set(phishing, file(phishing, [key + "1"]));
  const hit = await run("EXAMPLE.org.");
  assert.equal(hit["URL history"], "Reported URL host");
  assert.match(hit.TweetFeed, /^2 URLs/);
  assert.match(hit["Phishing.Database"], /^1 URL /);
  assert.equal(hit["Last reported"], now.slice(0, 10));
  assert.equal(hit.Tags, "#Campaign #URL");
  assert.equal(hit.Freshness, undefined);
  assert.equal(hit["Incomplete response"], undefined);
  assert.equal(
    (await run("mail.example.org"))["URL history"],
    "No match in this snapshot",
  );
  assert.match((await run("other.example.org")).Freshness, /Historical/);
  assert.deepEqual(
    calls,
    [phishing, tweet, phishing, tweet, phishing].map(
      (k) => "/SOC-Toolkit/network/" + k + ".idx",
    ),
  );
  ctrl.abort();
  await assert.rejects(run(host), { name: "AbortError" });
});
