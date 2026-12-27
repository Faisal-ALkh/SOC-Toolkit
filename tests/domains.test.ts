import test from "node:test";
import assert from "node:assert/strict";
import { domainEvidence, parseDomainFeed } from "../src/domains.ts";

const fixture = [
  "# Title: HaGeZi's Threat Intelligence Feeds - mini version",
  "# License: https://github.com/hagezi/dns-blocklists/blob/main/LICENSE",
  "# Expires: 8 hours",
  "# Last modified: 01 Jan 2020 00:00 UTC",
  "# Syntax: Domains (without subdomains)",
  "# Number of entries: 5",
  "example.org",
  "sub.example.org",
  "co.uk",
  "github.io",
  "example.github.io",
  "",
].join("\n");

test("Domain snapshot rejects partial responses, bad dates and invalid records", () => {
  assert.equal(
    parseDomainFeed(fixture.replaceAll("\n", "\r\n")).entries.size,
    5,
  );
  for (const invalid of [
    "<html>upstream unavailable</html>",
    fixture.replace("01 Jan 2020", "01 Jan 2999"),
    fixture.replace("entries: 5", "entries: 4"),
    fixture.replace("8 hours", "0 hours"),
    fixture.replace("example.github.io", "example.org"),
    fixture.replace("example.github.io", "https://example.org"),
    fixture.replace("example.github.io", "*.example.org"),
    fixture.replace("example.github.io", "example..org"),
    fixture.replace("# License:", "# Missing:"),
  ])
    assert.throws(() => parseDomainFeed(invalid));
});

test("A missing or malformed domain snapshot never produces a negative verdict", async (t) => {
  let status = 404;
  t.mock.method(
    globalThis,
    "fetch",
    async () => new Response("unavailable", { status }),
  );
  const signal = new AbortController().signal;
  await assert.rejects(domainEvidence("example.org", signal));
  status = 200;
  await assert.rejects(domainEvidence("example.org", signal));
});

test("Only whole labels match up to the registrable domain, including private suffixes", async (t) => {
  const calls: string[] = [];
  t.mock.method(
    globalThis,
    "fetch",
    async (url: string, options: RequestInit) => {
      calls.push(url);
      assert.equal(options.credentials, "omit");
      assert.equal(options.mode, "same-origin");
      assert.equal(options.redirect, "error");
      assert.equal(options.referrerPolicy, "no-referrer");
      return new Response(fixture);
    },
  );
  const signal = new AbortController().signal;
  for (const host of [
    "127.0.0.1",
    "localhost",
    "https://example.org/?secret",
    "co.uk",
    "github.io",
  ])
    assert.deepEqual(await domainEvidence(host, signal), {});
  assert.equal(calls.length, 0);
  const exact = await domainEvidence("EXAMPLE.ORG.", signal);
  assert.equal(exact["List check"], "Domain listed");
  assert.equal(exact["Matched domain"], "example.org");
  assert.equal(exact["Source date"], "2020-01-01T00:00:00.000Z");
  assert.match(exact.Freshness, /Historical/);
  for (const [host, ancestor] of [
    ["a.b.sub.example.org", "sub.example.org"],
    ["login.example.org", "example.org"],
    ["a.example.github.io", "example.github.io"],
  ]) {
    const result = await domainEvidence(host, signal);
    assert.equal(result["List check"], "Parent domain listed");
    assert.equal(result["Matched domain"], ancestor);
  }
  for (const host of [
    "notexample.org",
    "example.org.uk",
    "example.org.example.com",
    "example.co.uk",
    "other.github.io",
    "a.other.github.io",
  ]) {
    const result = await domainEvidence(host, signal);
    assert.equal(result["List check"], "No match in this snapshot");
    assert.equal(result["Matched domain"], undefined);
  }
  await assert.rejects(domainEvidence("example.org", AbortSignal.abort()));
  assert.deepEqual(calls, ["/SOC-Toolkit/network/tif.mini-onlydomains.txt"]);
});
