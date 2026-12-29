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

test("Carrier, privacy and custom domains are separate from local name patterns", () => {
  const p = emailLocal("rakumail.jp", "rakumail[.]jp", "zxwkqxfbz+unique-tag");
  assert.equal(p.Provider, "Rakuten Mobile");
  assert.equal(p["Provider country"], "Japan");
  assert.equal(p["Provider type"], "Consumer email");
  assert.equal(p.Username, "Random-looking pattern");
  assert.doesNotMatch(p["Username impersonation"], /Possible/);
  assert.doesNotMatch(JSON.stringify(p), /zxwkqxfbz|unique-tag/);
  const generic = emailLocal("example.it", "example.it", "info");
  assert.equal(generic.Username, "Role-based name");
  assert.equal(generic.Provider, undefined);
  assert.match(generic["Provider type"], /Custom/);
  assert.match(emailLocal("proton.me")["Provider type"], /Privacy/);
  assert.match(emailLocal("microsoft.com")["Provider type"], /corporate/);
  assert.equal(emailLocal("rakumail.jp.example.com").Provider, undefined);
  assert.equal(emailLocal("support.rakumail.jp").Provider, undefined);
});

test("A brand in an unrelated username and lookalike domains are distinct observations", () => {
  assert.match(
    emailLocal("gmail.com", "gmail.com", "office365-support")[
      "Username impersonation"
    ],
    /Possible office365/,
  );
  for (const name of [
    "microsoft.support",
    "micros0ft_security",
    "support-microsoft",
  ]) {
    const p = emailLocal("gmail.com", "gmail.com", name);
    assert.match(p["Username impersonation"], /Possible microsoft/);
    assert.doesNotMatch(p["Brand impersonation"], /Possible/);
  }
  assert.doesNotMatch(
    emailLocal("microsoft.com", "microsoft.com", "microsoft.support")[
      "Username impersonation"
    ],
    /Possible/,
  );
  assert.equal(
    emailLocal("gmail.com", "gmail.com", "company.ceo").Username,
    "Executive title",
  );
  for (const domain of [
    "micrsoft.com",
    "microsooft.com",
    "microsfot.com",
    "microsoft.click",
  ]) {
    assert.match(
      emailLocal(domain)["Domain similarity"],
      /Possible lookalike of microsoft\.com/,
    );
  }
  for (const domain of [
    "alerts.microsoft.com",
    "amazon.co.uk",
    "example.jp",
    "googlemail.com",
  ]) {
    const p = emailLocal(domain);
    assert.doesNotMatch(p["Domain similarity"], /Possible/);
    assert.doesNotMatch(p["Brand impersonation"], /Possible/);
  }
});

test("Missing DMARC and hard-fail SPF have distinct policy summaries, independent of web hosting", async () => {
  const loose = await emailDns(
    "example.it",
    signal,
    fixture({
      "example.it TXT": [txt("v=spf1 mx ~all")],
      "example.it MX": [{ type: 15, data: "10 mail.example.it." }],
      "_dmarc.example.it TXT": 3,
    }),
  );
  assert.equal(loose["Domain existence"], "Exists");
  assert.equal(loose["Spoofing protection"], "Limited · no DMARC");
  assert.equal(loose["Mail infrastructure"], "Same-domain MX · inbound");
  const strict = await emailDns(
    "example.jp",
    signal,
    fixture({
      "example.jp TXT": [txt("v=spf1 -all")],
      "example.jp MX": [
        { type: 15, data: "0 example-jp.mail.protection.outlook.com." },
      ],
      "_dmarc.example.jp TXT": [txt("v=DMARC1; p=reject")],
    }),
  );
  assert.equal(strict["Domain existence"], "Exists");
  assert.equal(strict.A, "");
  assert.equal(strict.AAAA, "");
  assert.equal(strict["Mail infrastructure"], "Microsoft 365 · inbound");
  assert.equal(strict["Spoofing protection"], "Strong · reject and hard fail");
  const fakeMX = await emailDns(
    "example.jp",
    signal,
    fixture({
      "example.jp MX": [
        { type: 15, data: "0 foo.mail.protection.outlook.com.example.net." },
      ],
    }),
  );
  assert.doesNotMatch(fakeMX["Mail infrastructure"], /Microsoft/);
});

test("DNS distinguishes NXDOMAIN, resolver failure, and contradictory answers", async () => {
  const missing = await emailDns("example.org", signal, async () => ({
    Status: 3,
  }));
  assert.equal(missing["Domain existence"], "Does not exist (NXDOMAIN)");
  assert.equal(missing["Spoofing protection"], "Not applicable");
  const outage = await emailDns("example.org", signal, async () => ({
    Status: 2,
  }));
  assert.equal(outage["Domain existence"], "Unavailable");
  assert.equal(outage["Mail infrastructure"], "Unavailable");
  assert.equal(outage["Spoofing protection"], "Unavailable");
  const conflict = await emailDns(
    "example.org",
    signal,
    fixture({ "example.org MX": 3 }),
  );
  assert.equal(conflict["Domain existence"], "Conflicting DNS answers");
  assert.equal(conflict["Spoofing protection"], "Unavailable");
});

test("The nearest published parent policy wins and conflicting policy tags are inconclusive", async () => {
  const requests: string[] = [];
  const results = await emailDns(
    "mail.us.example.org",
    signal,
    fixture(
      {
        "_dmarc.us.example.org TXT": [txt("v=DMARC1; p=none; sp=reject")],
        "_dmarc.example.org TXT": [txt("v=DMARC1; p=none; sp=none")],
      },
      requests,
    ),
  );
  assert.match(results.DMARC, /Reject.*parent/);
  assert.equal(requests.length, 6);
  const invalid = await emailDns(
    "example.org",
    signal,
    fixture({
      "_dmarc.example.org TXT": [txt("v=DMARC1; p=none; p=reject")],
    }),
  );
  assert.match(invalid.DMARC, /Invalid/);
  assert.doesNotMatch(invalid["Spoofing protection"], /Strong/);
});
