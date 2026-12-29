import test from "node:test";
import assert from "node:assert/strict";
import { classify } from "../src/ioc";
import { disposableEmail, emailDns, emailLocal } from "../src/email";

const signal = new AbortController().signal;
type Read = Parameters<typeof emailDns>[2];
type Answer = { type: number; data: string };
function fixture(
  records: Record<string, Answer[] | number>,
  requests: string[] = [],
): Read {
  return async (raw) => {
    requests.push(raw);
    const url = new URL(raw);
    const data =
      records[
        url.searchParams.get("name") + " " + url.searchParams.get("type")
      ] ?? [];
    return typeof data === "number"
      ? { Status: data }
      : { Status: 0, Answer: data };
  };
}
const txt = (data: string) => ({ type: 16, data });

test("Email lookalike and character clues stay independent of the provider type", () => {
  const spoof = emailLocal("micros0ft-alert.com");
  assert.match(spoof["Brand impersonation"], /Possible microsoft/i);
  assert.match(spoof["Suspicious characters"], /number substitutions/i);
  const mixed = "microsоft.com"; // The second o is Cyrillic.
  const idn = emailLocal(new URL("https://" + mixed).hostname, mixed);
  assert.match(idn["Brand impersonation"], /microsoft/i);
  assert.match(idn["Suspicious characters"], /mixed alphabets/i);
  const normal = emailLocal("alerts.microsoft.com", "alerts[.]microsoft[.]com");
  assert.doesNotMatch(normal["Brand impersonation"], /Possible/);
  assert.doesNotMatch(normal["Suspicious characters"], /Review/);
  assert.match(emailLocal("gmail.com")["Provider type"], /Common/);
  assert.match(emailLocal("example.it")["Provider type"], /Custom/);
});

test("Mail DNS asks only about the sender domain and its DMARC record", async () => {
  const row = classify("private.mailbox+tracking@example.it");
  assert.equal(row.type, "Email");
  const calls: string[] = [];
  const out = await emailDns(
    row.host!,
    signal,
    fixture(
      {
        "example.it A": [
          { type: 1, data: "8.8.8.8" },
          { type: 1, data: "8.8.8.8" },
          { type: 1, data: "192.168.0.1" },
          { type: 1, data: "invalid" },
          { type: 28, data: "1.1.1.1" },
        ],
        "example.it AAAA": [
          { type: 28, data: "2001:4860:4860::8888" },
          { type: 28, data: "::1" },
        ],
        "example.it MX": [
          { type: 15, data: "10 mx.example.org." },
          { type: 15, data: "20 mx2.example.org." },
        ],
        "example.it TXT": [
          txt("verification=do-not-echo"),
          txt('"v=spf1 include:mail.example.org " "-all"'),
        ],
        "_dmarc.example.it TXT": [
          txt("v=DMARC1; p=reject; sp=none; rua=mailto:private@example.org"),
        ],
      },
      calls,
    ),
  );
  assert.equal(out.A, "8.8.8.8");
  assert.equal(out.AAAA, "2001:4860:4860::8888");
  assert.equal(out.MX, "mx.example.org, mx2.example.org");
  assert.match(out.SPF, /hard fail/i);
  assert.equal(out.DMARC, "Reject");
  assert.doesNotMatch(JSON.stringify(out), /private|do-not-echo/);
  assert.equal(calls.length, 5);
  for (const url of calls)
    assert.match(
      url,
      /^https:\/\/dns\.google\/resolve\?name=(?:_dmarc\.)?example\.it&type=(?:A|AAAA|MX|TXT)$/,
    );
});

test("DMARC falls back to the parent policy only after a negative reply, and prefers sp for subdomains", async () => {
  const parent = "_dmarc.example.co.uk TXT";
  const calls: string[] = [];
  const values = await emailDns(
    "mail.example.co.uk",
    signal,
    fixture(
      {
        "_dmarc.mail.example.co.uk TXT": 3,
        [parent]: [txt("v=DMARC1; p=none; sp=quarantine;")],
        "mail.example.co.uk MX": [{ type: 15, data: "0 ." }],
        "mail.example.co.uk TXT": [txt("v=spf1 ~all")],
      },
      calls,
    ),
  );
  assert.match(values.DMARC, /Quarantine.*parent/i);
  assert.match(values.MX, /Null MX/);
  assert.match(values.SPF, /soft fail/i);
  assert.equal(calls.length, 6);
  const unavailableCalls: string[] = [];
  const partial = await emailDns(
    "mail.example.co.uk",
    signal,
    fixture(
      {
        "_dmarc.mail.example.co.uk TXT": 2,
        [parent]: [txt("v=DMARC1; p=reject;")],
        "mail.example.co.uk TXT": [txt("v=spf1 +all")],
      },
      unavailableCalls,
    ),
  );
  assert.equal(partial.DMARC, "Unavailable");
  assert.equal(unavailableCalls.length, 5);
  assert.match(partial.SPF, /Allows all/);
  assert.match(partial.MX, /No MX/);
});

test("Malformed and conflicting DNS answers never indicate successful message authentication", async () => {
  const out = await emailDns(
    "example.org",
    signal,
    fixture({
      "example.org TXT": [txt("v=spf1 -all"), txt("v=spf1 ~all")],
      "example.org MX": 2,
      "_dmarc.example.org TXT": [txt("v=DMARC1; p=bogus")],
    }),
  );
  assert.match(out.SPF, /Multiple/);
  assert.equal(out.MX, "Unavailable");
  assert.match(out.DMARC, /Invalid/);
  const duplicate = await emailDns(
    "example.org",
    signal,
    fixture({
      "_dmarc.example.org TXT": [
        txt("v=DMARC1; p=reject"),
        txt("v=DMARC1; p=none"),
      ],
    }),
  );
  assert.match(duplicate.DMARC, /Multiple/);
  assert.match(duplicate.SPF, /Not published/);
});

test("Raw addresses, private names and cancelled requests do not trigger DNS calls", async () => {
  const calls: string[] = [];
  for (const name of [
    "private@example.org",
    "mx.internal",
    "10.0.0.1",
    "example.org/path",
  ]) {
    await assert.rejects(emailDns(name, signal, fixture({}, calls)));
  }
  await assert.rejects(
    emailDns("example.org", AbortSignal.abort(), fixture({}, calls)),
  );
  assert.deepEqual(calls, []);
});

test("Disposable checks fetch one fixed same-origin resource and respect domain boundaries", async (t) => {
  const list =
    Array.from({ length: 12500 }, (_, i) => "dummy" + i + ".org").join("\n") +
    "\nmailinator.com\n";
  const urls: string[] = [];
  t.mock.method(
    globalThis,
    "fetch",
    async (url: string, options: RequestInit) => {
      urls.push(url);
      assert.equal(options.mode, "same-origin");
      assert.equal(options.credentials, "omit");
      return new Response(list);
    },
  );
  for (const name of ["mailinator.com", "sub.mailinator.com"])
    assert.match(
      (await disposableEmail(name, signal))["Disposable email"],
      /^Listed/,
    );
  for (const name of ["notmailinator.com", "mailinator.com.example.org"])
    assert.match(
      (await disposableEmail(name, signal))["Disposable email"],
      /^Not listed/,
    );
  assert.deepEqual(
    [...new Set(urls)],
    ["/SOC-Toolkit/network/disposable-domains.txt"],
  );
});
test("A truncated snapshot does not produce a false negative", async (t) => {
  t.mock.method(
    globalThis,
    "fetch",
    async () => new Response("mailinator.com\n"),
  );
  await assert.rejects(disposableEmail("example.org", signal));
});
