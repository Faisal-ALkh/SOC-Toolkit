import test from "node:test";
import assert from "node:assert/strict";
import { analyzeHeaders } from "../src/headers";

const sender = "alerts@example.co.uk";
const from = 'From: "News, Updates" <alerts@EXAMPLE.co.uk>';

test("Folded internet headers stay local and preserve sender domain alignment", (t) => {
  const fetch = t.mock.method(globalThis, "fetch", () => {
    throw Error("Network access");
  });
  const out = analyzeHeaders(
    [
      "Received: from outbound.example.co.uk (mx.example.co.uk [8.8.8.8])",
      "\tby mx.example.org with ESMTPS id privateid for <recipient@example.org>;",
      "Authentication-Results: mx.example.org;",
      " spf=pass (comment; spf=fail) smtp.mailfrom=bounce@mail.example.co.uk;",
      " dkim=pass header.d=example.co.uk header.s=selector;",
      " dmarc=pass (p=reject) header.from=example.co.uk",
      from,
      "Return-Path: <bounce@mailer.example.co.uk>",
      "Reply-To: <team@example.co.uk>",
      "Subject: private subject",
      "",
      "From: body@example.net",
      "Authentication-Results: bad.example; dmarc=fail",
    ].join("\r\n"),
    "alerts[@]example[.]co[.]uk",
  );
  assert.equal(out.error, undefined);
  assert.equal(out.from, sender);
  assert.equal(out.returnPath, "bounce@mailer.example.co.uk");
  assert.equal(out.replyTo, "team@example.co.uk");
  assert.equal(out.authservId, "mx.example.org");
  assert.deepEqual([out.spf, out.dkim, out.dmarc], ["pass", "pass", "pass"]);
  assert.deepEqual(out.warnings, []);
  assert.equal(out.sendingIp, "8.8.8.8");
  assert.match(out.hops[0], /outbound\.example\.co\.uk.*mx\.example\.org/);
  assert.match(out.notes.join(" "), /forged/);
  assert.doesNotMatch(
    JSON.stringify(out),
    /private|recipient|body@|selector|different domain/,
  );
  assert.equal(fetch.mock.callCount(), 0);
});

test("Unrelated destinations and mismatched sender are explicit, independently of authentication", () => {
  const out = analyzeHeaders(
    [
      from,
      "Reply-To: Other <reply@example.co.uk.example.net>",
      "Return-Path: <bounce@provider.co.uk>",
      "Authentication-Results: mx.example.com; spf=pass smtp.mailfrom=other.org; dkim=pass header.d=other.org; dmarc=fail header.from=example.co.uk",
    ].join("\n"),
    "someone@example.net",
  );
  assert.match(out.warnings.join(" "), /From differs.*Reply-To.*DMARC failed/);
  assert.match(
    out.notes.join(" "),
    /Return-Path.*SPF.*different domain.*DKIM.*different domain/,
  );
  const tenant = analyzeHeaders(
    "From: a@one.github.io\nReply-To: a@two.github.io",
    "a@one.github.io",
  );
  assert.match(tenant.warnings.join(" "), /Reply-To/);
});

test("Only the latest reported peer is eligible for an IP check", () => {
  for (const top of [
    "10.1.2.3",
    "127.0.0.1",
    "192.0.2.5",
    "fc00::1",
    "2001:db8::1",
    "8.8.8.8] [1.1.1.1",
  ]) {
    const out = analyzeHeaders(
      [
        "X-Originating-IP: [8.8.4.4]",
        "Received: from internal ([" + top + "]) by mx.example.org [8.8.4.4]",
        "Received: from forged.example.com [8.8.8.8] by mx.example.com",
        from,
      ].join("\n"),
      sender,
    );
    assert.equal(out.sendingIp, undefined);
    assert.equal(out.hops.length, 2);
    assert.match(out.notes.join(" "), /nonpublic or ambiguous/);
    assert.doesNotMatch(out.hops[0], /8\.8\.4\.4|10\.1\.2\.3|fc00|192\.0\.2/);
  }
  const ipv6 = analyzeHeaders(
    "Received: from relay ([IPv6:2001:4860:4860::8888]) by mx.example.com",
    sender,
  );
  assert.equal(ipv6.sendingIp, "2001:4860:4860::8888");
  const missing = analyzeHeaders(
    "Received: by mx.example.org [1.1.1.1]\nReceived: from [8.8.8.8] by mx.example.net",
    sender,
  );
  assert.equal(missing.sendingIp, undefined);
});

test("Authentication claims stay grouped by gateway, ignore quoted or commented claims", () => {
  const fields = [
    from,
    "Authentication-Results: mx.example.net.forged.org; spf=pass; dmarc=pass",
    'Authentication-Results: mx.example.net; dkim=fail reason="oops; spf=pass; dmarc=pass"; dkim=pass (a (nested; spf=pass)); dmarc=fail',
  ].join("\n");
  const out = analyzeHeaders(fields, sender, "MX.EXAMPLE.NET");
  assert.deepEqual(
    [out.spf, out.dkim, out.dmarc],
    ["unreported", "mixed", "fail"],
  );
  assert.match(out.warnings.join(" "), /DMARC/);
  const unavailable = analyzeHeaders(fields, sender, "other.example.net");
  assert.equal(unavailable.dmarc, "unreported");
  assert.match(unavailable.notes.join(" "), /No authentication report matches/);
  const first = analyzeHeaders(fields, sender);
  assert.equal(first.authservId, "mx.example.net.forged.org");
  assert.match(first.notes.join(" "), /Multiple authentication reports/);
  assert.equal(first.dkim, "unreported");
  const noId = analyzeHeaders(
    from +
      "\nAuthentication-Results: spf=softfail; dkim=none; dmarc=pass header.from=other.net",
    sender,
  );
  assert.equal(noId.spf, "softfail");
  assert.equal(noId.dkim, "none");
  assert.match(noId.warnings.join(" "), /different From domain/);
});

test("Ambiguous From values never become a trusted identity", () => {
  const result = analyzeHeaders(
    from + "\nFrom: test@example.org\nReturn-Path: <>",
    sender,
  );
  assert.equal(result.from, undefined);
  assert.equal(result.returnPath, undefined);
  assert.match(result.warnings.join(" "), /Multiple From/);
  assert.match(result.notes.join(" "), /Empty Return-Path/);
  const list = analyzeHeaders("From: a@example.org, b@example.org", sender);
  assert.equal(list.from, undefined);
  assert.match(list.notes.join(" "), /could not be read/);
});

test("Bounded input and malformed lines produce fixed diagnostics", () => {
  for (const text of [
    "",
    "Subject: secret",
    "This is a message body",
    " continuation",
    "From: a\u202eb@example.net",
    "From: " + "x".repeat(17000),
    "x".repeat(131073),
    "From: a@example.org\n" + " X\n".repeat(2049),
  ]) {
    const out = analyzeHeaders(text, sender);
    assert.ok(out.error);
    assert.doesNotMatch(
      JSON.stringify(out),
      /secret|continuation|message body|xxxxx/,
    );
    assert.equal(out.spf, "unreported");
  }
});

test("Display-address impersonation and misleading Received comments are identified", () => {
  const result = analyzeHeaders(
    [
      'From: "billing@example.org" <alerts@example.co.uk>',
      "Received: from example.org (forged [8.8.8.8] by fake) [1.1.1.1] by mx.example.net (ignored [8.8.4.4])",
      "Authentication-Results: mx.example.net; spf=fail; dkim=fail",
    ].join("\r\n"),
    sender,
  );
  assert.equal(result.sendingIp, undefined);
  assert.equal(result.from, sender);
  assert.match(result.warnings.join(" "), /display name.*SPF and DKIM/);
  assert.doesNotMatch(JSON.stringify(result), /billing|fake|8\.8\.4\.4/);
});
