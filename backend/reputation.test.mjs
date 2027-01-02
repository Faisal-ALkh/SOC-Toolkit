import test from "node:test";
import assert from "node:assert/strict";
import { reserve, pause } from "./limiter.mjs";
import { bounded } from "./worker.mjs";
import { embeddedUrls, isShareableUrl, urlScope } from "./url-policy.mjs";
const endpoint = "https://soc.example.org/v1/reputation";
const origin = "https://faisal-alkh.github.io";
const env = { VT_API_KEY: "vt-fixture", ABUSEIPDB_API_KEY: "abuse-fixture" };
const sample = { type: "IPv4", value: "8.8.8.8", vt: true, abuse: true };
const report = (type, id) => ({
  type,
  id,
  attributes: {
    last_analysis_stats: {
      malicious: 2,
      suspicious: 1,
      undetected: 14,
      harmless: 38,
    },
    last_analysis_date: 1700000000,
  },
});
const expected = {
  status: "ok",
  malicious: 2,
  suspicious: 1,
  total: 55,
  date: 1700000000,
  vendors: { malicious: [], suspicious: [] },
};
async function fresh(t, responder) {
  const states = {};
  const RATE_LIMITER = {
    getByName(name) {
      const state = (states[name] ??= {});
      return {
        reserve: (provider, slots) =>
          reserve(state, provider, slots, Date.now()),
        pause: (slot, reason, until) => pause(state, slot, reason, until),
      };
    },
  };
  const worker = (
    await import("./worker.mjs?case=" + encodeURIComponent(t.name))
  ).default;
  const f = t.mock.method(globalThis, "fetch", responder);
  async function post(payload, site = origin, bindings = env) {
    const body = JSON.stringify(payload);
    const headers = {
      Origin: site,
      "Content-Type": "text/plain",
      "Content-Length": String(body.length),
    };
    return worker.fetch(
      new Request(endpoint, { method: "POST", headers, body }),
      { RATE_LIMITER, ...bindings },
    );
  }
  return { post, f };
}
test("VirusTotal cooldown preserves AbuseIPDB results and suppresses upstream error bodies", async (t) => {
  let vtCalls = 0;
  const { post } = await fresh(t, async (url) => {
    if (url.startsWith("https://www.virustotal.com/")) {
      vtCalls++;
      return new Response(env.VT_API_KEY, {
        status: 429,
        headers: { "Retry-After": "120" },
      });
    }
    return Response.json({
      data: {
        ipAddress: sample.value,
        abuseConfidenceScore: 50,
        totalReports: 23,
      },
    });
  });
  for (let i = 0; i < 2; i++)
    assert.deepEqual(await (await post(sample)).json(), {
      vt: { status: "limited" },
      abuse: { status: "ok", score: 50, reports: 23, days: 90 },
    });
  assert.equal(vtCalls, 1);
});
test("Absent or blank AbuseIPDB secrets never trigger an outbound request", async (t) => {
  const { post, f } = await fresh(
    t,
    async () => new Response(null, { status: 403 }),
  );
  for (const bindings of [{}, { ABUSEIPDB_API_KEY: "   " }]) {
    const r = await post({ ...sample, vt: false }, origin, bindings);
    assert.deepEqual(await r.json(), { abuse: { status: "unavailable" } });
  }
  assert.equal(f.mock.callCount(), 0);
});
test("Reputation validates the exact input, scope, origin and selected providers before fetch", async (t) => {
  const { post, f } = await fresh(t, () => {
    throw Error("should not call");
  });
  assert.equal((await post(sample, "https://example.org")).status, 403);
  for (const changes of [
    { value: "10.0.0.2" },
    { value: "1.1.1.1?test=true" },
    { type: "IPv6", value: "2001:db8::1" },
    { type: "Domain", value: "example.org" },
    { type: "MD5", value: "a".repeat(32) },
    { type: "MD5", value: "a".repeat(31), abuse: false },
    { vt: 1 },
    { abuse: false, vt: false },
    { extra: "forbidden" },
    { type: "URL", value: "https://example.com/?token=private", abuse: false },
  ]) {
    assert.equal((await post({ ...sample, ...changes })).status, 400);
  }
  for (const value of [
    "localhost",
    "secrets.example.org",
    "a.b.internal",
    "192.168.0.1.example.org",
    "a../b.com",
    "u:a@site.com",
    "t.internal.example.org",
    "example.org?x=y",
    "127.0.0.1",
    "intranet.example.org",
  ]) {
    assert.equal(
      (await post({ ...sample, type: "Domain", value, abuse: false })).status,
      400,
      value,
    );
  }
  assert.equal(f.mock.callCount(), 0);
});
test("Authenticated reputation replies are reduced to verified fields for each provider", async (t) => {
  const { post, f } = await fresh(t, async (url, opts) => {
    assert.equal(opts.redirect, "error");
    assert.equal(opts.body, undefined);
    if (url === "https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8") {
      assert.deepEqual(opts.headers, {
        Accept: "application/json",
        "x-apikey": env.VT_API_KEY,
      });
      return Response.json({
        data: report("ip_address", sample.value),
        debug: env.VT_API_KEY,
      });
    }
    assert.equal(
      url,
      "https://api.abuseipdb.com/api/v2/check?ipAddress=8.8.8.8&maxAgeInDays=90",
    );
    assert.deepEqual(opts.headers, {
      Accept: "application/json",
      Key: env.ABUSEIPDB_API_KEY,
    });
    return Response.json({
      data: {
        ipAddress: sample.value,
        abuseConfidenceScore: 5,
        totalReports: 62,
        reports: [env.ABUSEIPDB_API_KEY],
      },
    });
  });
  const r = await post(sample);
  assert.equal(r.headers.get("Cache-Control"), "no-store");
  assert.deepEqual(await r.json(), {
    vt: expected,
    abuse: { status: "ok", score: 5, reports: 62, days: 90 },
  });
  assert.equal(f.mock.callCount(), 2);
  const only = await post({ ...sample, vt: false });
  assert.deepEqual(Object.keys(await only.json()), ["abuse"]);
  assert.equal(f.mock.callCount(), 3);
});
test("Browser and Worker agree on exact, sanitized, and host-only examples", () => {
  for (const target of [
    "https://www.example.com/download/software.exe",
    "https://example.com/login?page=2",
    "https://example.com/redirect?url=https://fake-login.example.net/signin",
    "https://example.com/redirect?next=https%3A%2F%2Fportal.example.org%2Fsignin",
  ]) {
    assert.deepEqual(urlScope(target), { kind: "Full URL", target });
    assert.equal(isShareableUrl(target), true);
  }
  for (const [link, target] of [
    [
      "https://account.example.com/password/reset?token=ABC123XYZ",
      "https://account.example.com/password/reset",
    ],
    [
      "https://portal.example.com/invoice/view?email=employee@example.org",
      "https://portal.example.com/invoice/view",
    ],
    [
      "https://example.org/docs?arbitrary=https%3A%2F%2Fexample.com%2Freset%3Ftoken%3Ddemovalue",
      "https://example.org/docs",
    ],
    ["https://example.org/docs#private", "https://example.org/docs"],
  ]) {
    assert.deepEqual(urlScope(link), { kind: "Sanitized URL", target });
    assert.equal(isShareableUrl(link), false);
    assert.equal(isShareableUrl(target), true);
  }
  for (const value of [
    "https://dash.cloudflare.com/" +
      "abcdef01".repeat(4) +
      "/workers/services/view/demo/production/settings",
    "https://alice:password@example.org/docs",
    "https://example.org/id/abc",
    "https://example.org/s/secret",
    "https://example.org/magic/xyz",
    "https://example.org/c/ABC123",
    "https://example.org/login/code",
    "https://example.org/access/abc",
    "https://example.org/A89b",
    "https://example.org/path/%2e./docs?token=test",
    "https://example.org/../docs",
    "https://example.org/%2e%2e/docs",
    "https://example.org/%252e%252e/docs",
    "https://example.org/a%2fb",
    "https://example.org/?token=test",
    "https://tenant-12.example.org/docs",
  ]) {
    assert.deepEqual(urlScope(value), { kind: "Host only" }, value);
    assert.equal(isShareableUrl(value), false, value);
  }
});
test("Short reset codes and private dashboards keep their entire path local", () => {
  for (const path of [
    "example.com/reset-password/abcd",
    "example.org/confirmEmail/6543",
    "example.org/forgot-password/6543",
    "example.org/verifyAccount/6543",
    "example.org/email-verification/6543",
    "example.org/password_reset/lisa?lang=en",
    "dash.example.com/acme/workers/services/view/demo/production/settings",
    "console.example.org/acme",
  ]) {
    const value = "https://" + path;
    assert.equal(isShareableUrl(value), false);
    assert.equal(urlScope(value).kind, "Host only");
  }
});
test("Known public pages pass without opening short sharing codes or private paths", () => {
  for (const target of [
    "http://testsafebrowsing.appspot.com/s/phishing.html",
    "https://example.net/en/s/malware.html",
    "https://example.org/t/index.php",
    "https://example.org/c/SIGNIN.HTM",
    "https://example.org/accounts/login",
    "https://example.net/auth/sign-in",
    "https://example.org/office365/login",
    "https://example.org/wp-admin/index.php",
    "https://admin.example.org/login",
    "https://auth.example.org/signin",
    "https://archive.zip/login",
    "https://video.mov/docs",
    "https://example.sh/download",
    "https://example.org/s/phishing.html?lang=en&page=2",
  ]) {
    assert.deepEqual(urlScope(target), { kind: "Full URL", target });
    assert.equal(isShareableUrl(target), true, target);
    const wrapped = "https://example.com/go?next=" + encodeURIComponent(target);
    assert.equal(isShareableUrl(wrapped), true, wrapped);
  }
  for (const path of [
    "/s/a8F92kLm7xQp39",
    "/u/alice",
    "/pwreset/dummy",
    "/webauthn/dummy",
    "/new-password/dummy",
    "/s/a8F92kLm7xQp39.html",
    "/s/short",
    "/s/lisa.html",
    "/s/phishing.html/private",
    "/s/abcd/login",
    "/s/ab12abcd/phishing.html",
    "/s/phishing%2Ehtml",
    "/s/%2e%2e/index.html",
    "/c/alice.php",
    "/t/xy",
    "/account/lisa",
    "/reset/login/index.html",
    "/id/s/login.html",
    "/password/reset/verify.html",
    "/invite/s/phishing.html",
    "/private/t/login.html",
    "/admin/workers/index.php",
    "/sign-in/XmAB",
    "/~alice/index.html",
    "/teams/finance",
    "/pwd/abcd",
    "/reports/10.0.0.1",
    "/join/group",
    "/file/d/alice/view",
    "/document/d/sharecode",
    "/drive/folders/abcd",
    "/download/A91b.php",
  ]) {
    const link = "https://example.org" + path;
    assert.deepEqual(urlScope(link), { kind: "Host only" }, path);
    assert.equal(isShareableUrl(link), false, link);
    const wrapped = "https://example.com/go?url=" + encodeURIComponent(link);
    assert.equal(isShareableUrl(wrapped), false, wrapped);
  }
  for (const suffix of [
    "?token=DEMO_ONLY",
    "?email=someone@example.org",
    "?unknown=anything",
    "?next=https://example.org/s/unknown",
    "#private",
  ]) {
    const target = "https://example.org/s/phishing.html";
    assert.deepEqual(urlScope(target + suffix), {
      kind: "Sanitized URL",
      target,
    });
    assert.equal(isShareableUrl(target + suffix), false);
  }
});
test("Redirect aliases extract the destination while protecting nested secrets", () => {
  for (const key of [
    "returnUrl",
    "redirectUri",
    "redirectUrl",
    "redirect-to",
    "return_uri",
  ]) {
    const dest = "https://www.example.org/signin";
    const url =
      "https://example.com/go?" + key + "=" + encodeURIComponent(dest);
    assert.deepEqual(embeddedUrls(new URL(url)), [dest]);
    assert.equal(isShareableUrl(url), true);
    assert.equal(
      isShareableUrl(url + encodeURIComponent("?token=private")),
      false,
    );
  }
});
test("Nested and encoded redirects cannot carry private values through an allowed parameter", () => {
  for (const value of [
    "https://example.org/id/abcd",
    "https://example.org/%2e%2e/docs",
    "https://example.org/docs?token=hidden",
    "https://example.org/signin#access_token=hidden",
    "https://alice:pw@example.org/",
    "https://example.org/go?next=https://example.net/s/secret",
    "https://internal.example.org/docs",
    "http://127.0.0.1/",
  ]) {
    const raw = "https://example.com/go?next=" + encodeURIComponent(value);
    const u = new URL(raw);
    assert.deepEqual(embeddedUrls(u), [value]);
    assert.equal(isShareableUrl(raw), false, raw);
    assert.deepEqual(urlScope(raw), {
      kind: "Sanitized URL",
      target: "https://example.com/go",
    });
    assert.notEqual(urlScope(value).kind, "Full URL", value);
    const twice =
      "https://example.com/go?next=" +
      encodeURIComponent(encodeURIComponent(value));
    assert.deepEqual(embeddedUrls(new URL(twice)), [value]);
    assert.equal(isShareableUrl(twice), false);
  }
  for (const query of [
    "page=2%26token%3Dsecret",
    "page=2&Page=123",
    "redirect=http://a.example.org/&token=secret",
    "auth=https://example.org/",
  ]) {
    const url = "https://example.com/go?" + query;
    assert.equal(isShareableUrl(url), false);
    assert.equal(urlScope(url).target, "https://example.com/go");
  }
});
test("Blocked and sensitive URLs never leave the Worker or consume a provider request", async (t) => {
  const { post, f } = await fresh(t, () => new Response(null, { status: 404 }));
  const check = (value, abuse = false) =>
    post({ type: "URL", value, vt: true, abuse });
  for (const value of [
    "file:///local.txt",
    "https://localhost/admin",
    "https://a.corp/",
    "https://[::1]/",
    "https://192.168.10.1/",
    "https://10.0.0.1.example.org/",
    "https://intranet.example.org/",
    "https://user:password@example.org/",
    "https://portal.example.org/invoice/view?email=employee@example.org",
    "https://account.example.org/password/reset?token=ABC123XYZ",
    "https://dash.cloudflare.com/" +
      "abcd0123".repeat(4) +
      "/workers/services/view/demo/production/settings",
    "https://example.org/redirect?url=https%3A%2F%2Fprivate.example.org%2Freset%3Ftoken%3Ddemo",
    "https://example.org/#access_token=private",
    "https://example.org/s/a8F92kLm7xQp39",
    "https://example.org/s/phishing.html?token=private",
    "https://example.org/secret/s/phishing.html",
    "https://example.org/" + "x".repeat(4097),
  ])
    assert.equal((await check(value)).status, 400, value);
  assert.equal((await check("https://example.org/", true)).status, 400);
  assert.equal(f.mock.callCount(), 0);
  assert.deepEqual(await (await check("https://example.org/login")).json(), {
    vt: { status: "unknown" },
  });
  assert.equal(f.mock.callCount(), 1);
});
test("Public and sanitized URLs use only the VT URL-report GET with UTF-8 unpadded base64url", async (t) => {
  const id = "a".repeat(64);
  let current;
  const { post, f } = await fresh(t, async (url, opts) => {
    assert.equal(
      url,
      "https://www.virustotal.com/api/v3/urls/" +
        Buffer.from(current, "utf8").toString("base64url"),
    );
    assert.equal(opts.method ?? "GET", "GET");
    assert.equal(opts.body, undefined);
    assert.equal(opts.redirect, "error");
    assert.equal(opts.headers["x-apikey"], env.VT_API_KEY);
    const data = report("url", id);
    data.attributes.url = current;
    data.attributes.last_final_url = "https://private.example.org/";
    data.attributes.last_analysis_results = {
      URLQuery: {
        category: "suspicious",
        result: "spam",
        engine_name: "URLQuery",
      },
      Example: {
        category: "malicious",
        result: "suspicious",
        engine_name: "Example",
      },
      Vendor2: { category: "malicious", engine_name: "Another" },
    };
    return Response.json({ data });
  });
  for (const value of [
    "https://www.example.com/download/software.exe",
    "https://portal.example.com/invoice/view",
    "https://account.example.com/password/reset",
    "https://example.com/redirect?url=https://fake-login.example.net/signin",
  ]) {
    current = value;
    const r = await post({ type: "URL", value, vt: true, abuse: false });
    assert.equal(r.status, 200, value);
    assert.deepEqual(await r.json(), {
      vt: {
        ...expected,
        id,
        vendors: {
          malicious: ["Another", "Example"],
          suspicious: ["URLQuery"],
        },
      },
    });
  }
  assert.equal(f.mock.callCount(), 4);
});
test("URL reports require a matching URL, report type and valid identifier", async (t) => {
  const value = "https://example.org/docs";
  const data = report("url", "b".repeat(64));
  const { post } = await fresh(t, async () => Response.json({ data }));
  const query = async () =>
    (await post({ type: "URL", value, vt: true, abuse: false })).json();
  const failure = { vt: { status: "unavailable" } };
  assert.deepEqual(await query(), failure);
  data.attributes.url = value.toLowerCase() + "/other";
  assert.deepEqual(await query(), failure);
  data.attributes.url = value;
  data.type = "domain";
  assert.deepEqual(await query(), failure);
  data.type = "url";
  data.id = "invalid";
  assert.deepEqual(await query(), failure);
});
test("URL reports accept public IPv4, IPv6 and long canonical public paths without truncating the lookup", async (t) => {
  const { post, f } = await fresh(t, async (url) => {
    const data = report("url", "c".repeat(64));
    data.attributes.url = Buffer.from(
      url.split("/").at(-1),
      "base64url",
    ).toString("utf8");
    return Response.json({ data });
  });
  for (const value of [
    "http://testsafebrowsing.appspot.com/s/phishing.html",
    "https://8.8.8.8/login",
    "https://[2001:4860:4860::8888]/help",
    "https://example.org/" + "docs/".repeat(80) + "guide?page=2",
  ]) {
    const r = await post({ type: "URL", value, vt: true, abuse: false });
    assert.deepEqual(await r.json(), {
      vt: { ...expected, id: "c".repeat(64) },
    });
  }
  assert.equal(f.mock.callCount(), 4);
});
test("Vendor lists across host and hash reports are deduplicated, filtered and grouped by normalized categories", async (t) => {
  let data;
  const { post } = await fresh(t, async () => Response.json({ data }));
  for (const [type, value, objectType] of [
    ["IPv4", "8.8.8.8", "ip_address"],
    ["IPv6", "2001:4860:4860::8888", "ip_address"],
    ["Domain", "example.org", "domain"],
    ["SHA-256", "f".repeat(64), "file"],
  ]) {
    data = report(objectType, value);
    data.attributes.last_analysis_results = {
      alpha: {
        category: "malicious",
        engine_name: "Alpha AV",
        result: env.VT_API_KEY,
      },
      duplicate: { category: "malicious", engine_name: "  ALPHA AV " },
      hidden: { category: "malicious", engine_name: env.VT_API_KEY },
      injected: { category: "malicious", engine_name: "<script>" },
      control: { category: "malicious", engine_name: "Hidden\u202e" },
      url: { category: "malicious", engine_name: "https://example.org/" },
      negative: { category: "undetected", engine_name: "Unflagged" },
      fallback: { category: "malicious" },
      extra: { category: "malicious", engine_name: "Outside reported count" },
      beta: { category: "suspicious", engine_name: "Beta.ai", result: "spam" },
      empty: null,
    };
    const r = await post({ type, value, vt: true, abuse: false });
    assert.deepEqual(await r.json(), {
      vt: {
        ...expected,
        vendors: {
          malicious: ["Alpha AV", "fallback"],
          suspicious: ["Beta.ai"],
        },
      },
    });
  }
});
test("File lookups match MD5, SHA-1 or SHA-256 and domain lookups match the name", async (t) => {
  const { post, f } = await fresh(t, async (url) => {
    const id = url.split("/").at(-1);
    if (url === "https://www.virustotal.com/api/v3/domains/example.org")
      return Response.json({ data: report("domain", id) });
    assert.equal(url, "https://www.virustotal.com/api/v3/files/" + id);
    const data = report("file", "a".repeat(64));
    data.attributes.md5 = "a".repeat(32);
    data.attributes.sha1 = "a".repeat(40);
    return Response.json({ data });
  });
  for (const [type, value] of [
    ["Domain", "example.org"],
    ["MD5", "a".repeat(32)],
    ["SHA-1", "a".repeat(40)],
    ["SHA-256", "a".repeat(64)],
  ])
    assert.deepEqual(
      await (await post({ type, value, vt: true, abuse: false })).json(),
      { vt: expected },
    );
  assert.deepEqual(await (await post({ ...sample, abuse: false })).json(), {
    vt: { status: "limited" },
  });
  assert.equal(f.mock.callCount(), 4);
});
test("IP context only carries the organization, public certificate name and observation time", async (t) => {
  const data = report("ip_address", sample.value);
  const { post } = await fresh(t, async () => Response.json({ data }));
  const query = async () =>
    (await (await post({ ...sample, abuse: false })).json()).vt;
  Object.assign(data.attributes, {
    whois:
      "Organization: Example (EX)\r\nOrgName: Example Company, Inc.\r\nAbuseEmail: avoid@example.org",
    last_https_certificate: {
      subject: { CN: "*.EXAMPLE.ORG", O: "Do not include" },
    },
    last_https_certificate_date: 1700000000,
  });
  assert.deepEqual(await query(), {
    ...expected,
    organization: "Example Company, Inc.",
    certificate: "*.example.org",
    observed: 1700000000,
  });
  data.attributes.whois =
    "organisation: ORG-EXAMPLE-RIPE\norg-name: Example ISP";
  data.attributes.last_https_certificate.subject.CN =
    "https://bad.example.org?q=1";
  assert.deepEqual(await query(), { ...expected, organization: "Example ISP" });
  data.attributes.whois = "OrgName: " + env.VT_API_KEY;
  data.attributes.last_https_certificate.subject.CN =
    env.VT_API_KEY + ".example.org";
  assert.deepEqual(await query(), expected);
});
test("A file response separates aliases, provider signature status, signer and counter signer chains", async (t) => {
  const id = "a".repeat(64);
  const data = report("file", id);
  const { post, f } = await fresh(t, async () => Response.json({ data }));
  const query = async () =>
    (
      await (
        await post({ type: "SHA-256", value: id, vt: true, abuse: false })
      ).json()
    ).vt;
  Object.assign(data.attributes, {
    meaningful_name: "Example.exe",
    names: [
      "Example.exe",
      "Copy.exe",
      "كلمة.exe",
      "Copy.exe",
      "../bad.exe",
      env.VT_API_KEY,
      "\u202eevil.txt",
      "<script>",
    ],
    signature_info: {
      verified: "Signed",
      signers: "Example, Inc.; Code Signing CA; Root CA",
      "signers details": [
        { name: "Example, Inc.", status: "Valid", serial: env.VT_API_KEY },
      ],
      "counter signers": "Timestamp; Timestamp CA",
      "signing date": "01:22 PM 2/13/2021",
      product: "Sample",
      copyright: "© Example, Inc.",
      company: "Example, Inc.",
      debug: env.VT_API_KEY,
    },
  });
  assert.deepEqual(await query(), {
    ...expected,
    name: "Example.exe",
    names: ["Copy.exe", "كلمة.exe"],
    verified: "Signed",
    signerStatus: "Valid",
    signers: ["Example, Inc.", "Code Signing CA", "Root CA"],
    counterSigners: ["Timestamp", "Timestamp CA"],
    signedDate: "01:22 PM 2/13/2021",
    product: "Sample",
    copyright: "© Example, Inc.",
    company: "Example, Inc.",
  });
  data.attributes.meaningful_name = env.VT_API_KEY;
  data.attributes.names = ["fallback.bin"];
  data.attributes.signature_info = { verified: "Unsigned" };
  assert.deepEqual(await query(), {
    ...expected,
    name: "fallback.bin",
    verified: "Unsigned",
  });
  data.attributes.signature_info = {
    "signers details": [{ name: "Signer" }],
    "counter signers details": [{ name: "Time CA" }],
    company: env.VT_API_KEY,
    verified: "bearer sensitive",
  };
  assert.deepEqual(await query(), {
    ...expected,
    name: "fallback.bin",
    signers: ["Signer"],
    counterSigners: ["Time CA"],
  });
  data.attributes.names = Array.from(
    { length: 400 },
    (_, i) => "文".repeat(245) + i,
  );
  const bounded = await query();
  assert.ok(bounded.names.length <= 100);
  assert.ok(Buffer.byteLength(JSON.stringify(bounded)) < 65536);
  assert.equal(f.mock.callCount(), 4);
});
test("Domain context uses registrant organization, issuer, TLS dates and matching public address records only", async (t) => {
  const name = "example.org";
  const data = report("domain", name);
  const { post, f } = await fresh(t, async () => Response.json({ data }));
  const query = async () =>
    (
      await (
        await post({ type: "Domain", value: name, vt: true, abuse: false })
      ).json()
    ).vt;
  Object.assign(data.attributes, {
    whois:
      "Registrar: Not the registrant\nRegistrant Organization: Example Ltd\nRegistrant email: private@example.org",
    last_https_certificate: {
      subject: { CN: "*.EXAMPLE.ORG", O: "Example TLS Ltd" },
      issuer: { CN: "Example Issuer" },
      validity: {
        not_before: "2025-01-01 00:00:00",
        not_after: "2026-01-01 00:00:00",
      },
    },
    last_https_certificate_date: 1700000000,
    last_dns_records: [
      { type: "A", value: "8.8.8.8" },
      { type: "A", value: "8.8.8.8" },
      { type: "AAAA", value: "2001:4860:4860:0::8888" },
      { type: "AAAA", value: "1.1.1.1" },
      { type: "A", value: "127.0.0.1" },
      { type: "A", value: "192.0.2.1" },
      { type: "MX", value: "1.1.1.1" },
      { type: "TXT", value: env.VT_API_KEY },
      null,
    ],
  });
  assert.deepEqual(await query(), {
    ...expected,
    organization: "Example Ltd",
    subjectOrg: "Example TLS Ltd",
    issuer: "Example Issuer",
    certificate: "*.example.org",
    observed: 1700000000,
    validFrom: "2025-01-01 00:00:00",
    validTo: "2026-01-01 00:00:00",
    ips: ["8.8.8.8", "2001:4860:4860::8888"],
  });
  Object.assign(data.attributes, {
    whois:
      "Registrar: Example Ltd\nRegistrant Organization: REDACTED FOR PRIVACY",
    last_dns_records: {},
    last_https_certificate_date: 9999999999999,
    last_https_certificate: {
      subject: { CN: env.VT_API_KEY + ".example.org", O: env.VT_API_KEY },
      issuer: { CN: "contact@example.org" },
    },
  });
  assert.deepEqual(await query(), expected);
  assert.equal(f.mock.callCount(), 2);
});
test("Missing or failed engine scans retain verified metadata without inventing detection counts", async (t) => {
  const data = report("domain", "example.org");
  data.attributes.last_https_certificate = { subject: { CN: "*.example.org" } };
  const { post } = await fresh(t, async () => Response.json({ data }));
  for (const stats of [
    undefined,
    {},
    { malicious: 0, suspicious: 0, timeout: 66 },
    { malicious: 0, suspicious: 0, "type-unsupported": 12, failure: 2 },
  ]) {
    data.attributes.last_analysis_stats = stats;
    const r = await post({
      ...sample,
      type: "Domain",
      value: data.id,
      abuse: false,
    });
    assert.deepEqual(await r.json(), {
      vt: { status: "incomplete", certificate: "*.example.org" },
    });
  }
});
test("Quota, no report, mismatched identities and exceptions never become zero scores", async (t) => {
  const replies = [
    Response.json({ data: report("ip_address", "1.1.1.1") }),
    Response.json({
      data: {
        ipAddress: sample.value,
        abuseConfidenceScore: 101,
        totalReports: 1,
      },
    }),
    new Response(null, { status: 404 }),
    new Response(env.ABUSEIPDB_API_KEY, { status: 429 }),
    new Response(env.VT_API_KEY, { status: 403 }),
  ];
  const { post, f } = await fresh(t, async () => replies.shift());
  const check = async (v, a) =>
    assert.deepEqual(await (await post(sample)).json(), {
      vt: { status: v },
      abuse: { status: a },
    });
  await check("unavailable", "unavailable");
  await check("unknown", "limited");
  await check("unauthorized", "limited");
  assert.equal(f.mock.callCount(), 5);
});
test("Three distinct credentials each get four reservations, then stop before fetch", async (t) => {
  const seen = [];
  const { post } = await fresh(t, async (_, opts) => {
    seen.push(opts.headers["x-apikey"]);
    return new Response(null, { status: 404 });
  });
  const config = { ...env, VT_API_KEY2: "second", VT_API_KEY3: "third" };
  const results = await Promise.all(
    Array.from({ length: 14 }, async () =>
      (await post({ ...sample, abuse: false }, origin, config)).json(),
    ),
  );
  assert.deepEqual(
    seen,
    Array.from({ length: 4 }, () => [env.VT_API_KEY, "second", "third"]).flat(),
  );
  assert.equal(results.filter((r) => r.vt.status === "limited").length, 2);
  assert.doesNotMatch(JSON.stringify(results), /vt-fixture|second|third/);
});
test("Blank and duplicate credentials cannot multiply capacity", async (t) => {
  const { post, f } = await fresh(
    t,
    async () => new Response(null, { status: 404 }),
  );
  const bindings = {
    ...env,
    VT_API_KEY2: "  " + env.VT_API_KEY,
    VT_API_KEY3: "  ",
  };
  for (let i = 0; i < 5; i++) {
    const data = await (
      await post({ ...sample, abuse: false }, origin, bindings)
    ).json();
    assert.equal(data.vt.status, i < 4 ? "unknown" : "limited");
  }
  assert.equal(f.mock.callCount(), 4);
});
test("Per-slot windows release only expired reservations and retain provider cooldowns", () => {
  const state = {};
  const next = (t) => reserve(state, "vt", [0, 1, 2], t);
  for (let i = 0; i < 12; i++) assert.equal(next(i * 1000).slot, i % 3);
  assert.equal(next(59999).status, "limited");
  assert.equal(next(60000).slot, 0);
  assert.equal(next(60000).status, "limited");
  pause(state, 0, "auth", 160000);
  assert.equal(next(64000).slot, 1);
  pause(state, 1, "rate", 150000);
  assert.equal(
    reserve(JSON.parse(JSON.stringify(state)), "vt", [0, 1, 2], 120000).status,
    "limited",
  );
  assert.equal(next(150000).slot, 2);
  assert.equal(next(160000).slot, 0);
});
test("Upgrade preserves active timestamps and cooldowns without a fresh burst", () => {
  const state = { times: [10, 20, 30, 40], last: 0, until: 60015 };
  const next = (t) => reserve(state, "vt", [0, 1, 2], t);
  assert.equal(next(100).status, "limited");
  assert.equal(next(60010).status, "limited");
  assert.deepEqual(
    [next(60015).slot, next(60015).slot, next(60015).slot],
    [0, 1, 2],
  );
  assert.equal(next(60019).status, "limited");
  assert.equal(next(60020).slot, 0);
  const abuse = { times: Array(12).fill(0) };
  assert.equal(reserve(abuse, "abuse", [0], 59999).status, "limited");
  assert.equal(reserve(abuse, "abuse", [0], 60000).status, "ok");
});
test("The budget expires at 60s and overlapping pauses cannot shorten it", () => {
  const state = {};
  for (let i = 0; i < 4; i++)
    assert.equal(reserve(state, "vt", [0], 0).status, "ok");
  assert.equal(reserve(state, "vt", [0], 59999).status, "limited");
  assert.equal(reserve(state, "vt", [0], 60000).status, "ok");
  pause(state, 0, "rate", 220000);
  pause(state, 0, "rate", 130000);
  assert.equal(reserve(state, "vt", [0], 140000).status, "limited");
});
test("AbuseIPDB auth pauses stay distinct and malformed VT data is contained", async (t) => {
  const { post, f } = await fresh(t, async (url) =>
    url.includes("abuseipdb")
      ? new Response(null, { status: 401 })
      : Response.json({}),
  );
  for (let i = 0; i < 2; i++)
    assert.deepEqual(await (await post(sample)).json(), {
      vt: { status: "unavailable" },
      abuse: { status: "unauthorized" },
    });
  assert.equal(f.mock.callCount(), 3);
});
test("Missing binding fails closed; a stuck operation is aborted", async (t) => {
  const { post, f } = await fresh(t, async () => Response.json({}));
  assert.deepEqual(
    await (
      await post(sample, origin, { ...env, RATE_LIMITER: undefined })
    ).json(),
    { vt: { status: "unavailable" }, abuse: { status: "unavailable" } },
  );
  assert.equal(f.mock.callCount(), 0);
  let signal;
  assert.deepEqual(
    await bounded((s) => {
      signal = s;
      return new Promise(() => {});
    }, 15),
    { status: "unavailable" },
  );
  assert.equal(signal.aborted, true);
});
test("Four distinct credentials handle 16 requests, suppressing the 17th", async (t) => {
  const seen = [];
  const { post } = await fresh(t, async (_, opts) => {
    seen.push(opts.headers["x-apikey"]);
    return new Response(null, { status: 404 });
  });
  const bindings = {
    ...env,
    VT_API_KEY2: "slot2",
    VT_API_KEY3: "slot3",
    VT_API_KEY4: "slot4",
  };
  const results = await Promise.all(
    Array.from({ length: 17 }, async () =>
      (await post({ ...sample, abuse: false }, origin, bindings)).json(),
    ),
  );
  assert.deepEqual(
    seen,
    Array.from({ length: 4 }, () => [
      env.VT_API_KEY,
      "slot2",
      "slot3",
      "slot4",
    ]).flat(),
  );
  assert.equal(results[16].vt.status, "limited");
});
test("Daily UTC counters roll over per key, survive restarts and preserve the rolling minute", () => {
  let state = {};
  const next = (now) => reserve(state, "vt", [0, 1, 2, 3], now);
  for (let i = 0; i < 2000; i++) {
    const now = Math.floor(i / 4) * 60000;
    assert.equal(next(now).slot, i % 4);
    if (i % 500 === 499) state = JSON.parse(JSON.stringify(state));
  }
  assert.deepEqual(state.daily.used, [500, 500, 500, 500]);
  assert.equal(next(86399999).status, "limited");
  assert.equal(next(86400000).slot, 0);
  assert.deepEqual(state.daily.used, [1, 0, 0, 0]);
  state = {};
  for (let i = 0; i < 4; i++)
    assert.equal(reserve(state, "vt", [0], 86399999).slot, 0);
  assert.equal(next(86400000).slot, 1);
  assert.equal(next(86459999).slot, 2);
  assert.equal(reserve(state, "vt", [0], 86459999).slot, 0);
});
test("A key with one daily slot left hands the very next reservation to the second", () => {
  const s = { daily: { day: 0, used: [499, 0, 0, 0] } };
  assert.deepEqual(
    [0, 1].map(() => reserve(s, "vt", [0, 1, 2, 3], 1000).slot),
    [0, 1],
  );
  assert.deepEqual(s.daily.used, [500, 1, 0, 0]);
  assert.deepEqual(
    [2, 3, 4].map((i) => reserve(s, "vt", [0, 1, 2, 3], i * 60000).slot),
    [2, 3, 1],
  );
});
test("Round robin persists through idle hours, restarts and UTC rollovers", () => {
  let state = {};
  for (let i = 0; i < 16; i++) {
    state = JSON.parse(JSON.stringify(state));
    assert.equal(
      reserve(state, "vt", [0, 1, 2, 3], (22 + 3 * i) * 3600000).slot,
      i % 4,
    );
  }
});
test("Unavailable and missing slots are skipped, rejected requests keep their turn", () => {
  const state = {
    daily: { day: 0, used: [500, 4, 10, 2] },
    windows: [[], [1, 1, 1, 1]],
  };
  pause(state, 2, "auth", 3000);
  assert.equal(reserve(state, "vt", [0, 1, 2, 3], 2).slot, 3);
  assert.equal(reserve(state, "vt", [0, 1, 2], 3).status, "limited");
  assert.equal(state.nextSlot, 0);
  assert.equal(reserve(state, "vt", [0, 1, 2, 3], 3000).slot, 2);
  assert.equal(reserve(state, "vt", [0, 1, 2], 60001).slot, 1);
  assert.equal(reserve(state, "vt", [0, 1, 2, 3], 60002).slot, 2);
});
