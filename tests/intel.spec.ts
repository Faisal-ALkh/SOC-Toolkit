import { baseURL } from "./target";
import { createHash } from "node:crypto";
import {
  test,
  expect,
  type Locator,
  type Page,
  type Route,
} from "@playwright/test";

const field = (page: Page) =>
  page.getByRole("textbox", { name: "Indicator", exact: true });
const button = (page: Page, name: string) =>
  page.getByRole("button", { name, exact: true });
const card = (page: Page, name: string) =>
  page
    .locator("section")
    .filter({ has: page.getByRole("heading", { name, exact: true }) });
const ipinfoURL = new URL(
  "https://soc-toolkit-backend.faisal-alkherayef.workers.dev/v1/ipinfo",
);
const reputationURL = new URL("/v1/reputation", ipinfoURL);
const circlURL = new URL("/v1/circl", ipinfoURL);
async function inlineLink(area: Locator, href: string) {
  const link = area.locator('a.providerLink[href="' + href + '"]');
  await expect(link).toBeVisible();
  await expect(link).toHaveAttribute("target", "_blank");
  await expect(link).toHaveAttribute("rel", /noopener/);
  await expect(link).toHaveAttribute("rel", /noreferrer/);
}
async function ipLinks(page: Page, ip: string) {
  const summary = page.locator(".intelSummary");
  for (const prefix of [
    "https://www.virustotal.com/gui/ip-address/",
    "https://www.abuseipdb.com/check/",
    "https://ipinfo.io/",
  ])
    await inlineLink(summary, prefix + ip);
}
async function checkCompactResults(page: Page) {
  await expect(page.locator(".intelSummary")).toBeVisible();
  await expect(
    page.getByText("Investigation notes", { exact: true }),
  ).toBeVisible();
  await expect(
    page.getByText("View existing reports", { exact: true }),
  ).toHaveCount(0);
  await expect(page.locator('input[type="file"]')).toHaveCount(0);
  await expect(
    page.getByRole("heading", { name: "External reports", exact: true }),
  ).toHaveCount(0);
  await expect(
    page.getByRole("button", {
      name: /^(Copy IOC|Copy Provider Links|Copy Summary|JSON|CSV|Send to IOC Sweep)$/,
    }),
  ).toHaveCount(0);
}
const headers = {
  "access-control-allow-origin": "*",
  "access-control-allow-headers": "authorization",
  "access-control-allow-methods": "GET, POST, OPTIONS",
};
async function intercept(
  page: Page,
  respond?: (r: Route, u: URL) => Promise<void>,
) {
  const calls: URL[] = [];
  await page.route("**/*", async (r) => {
    const req = r.request(),
      url = new URL(req.url());
    if (url.href.startsWith(baseURL)) return r.continue();
    if (req.method() === "OPTIONS") return r.fulfill({ status: 204, headers });
    calls.push(url);
    if (!respond) return r.abort();
    await respond(r, url);
  });
  return calls;
}
async function analyze(page: Page, s: string) {
  await field(page).fill(s);
  await button(page, "Analyze").click();
}
async function openSources(page: Page) {
  const toggle = page.locator(".intelSourcePanel > summary");
  await expect(toggle).toBeVisible();
  if (!(await page.locator(".intelSources").isVisible())) await toggle.click();
  await expect(page.locator(".intelSources")).toBeVisible();
}
async function checkStorage(page: Page) {
  const state = await page.evaluate(async () => ({
    local: { ...localStorage },
    session: { ...sessionStorage },
    cookies: document.cookie,
    caches: await caches.keys(),
    databases: await indexedDB.databases(),
    route: location.href,
  }));
  expect(state.session).toEqual({});
  expect(state.cookies).toBe("");
  expect(state.caches).toEqual([]);
  expect(state.databases).toEqual([]);
  expect(
    Object.keys(state.local).filter((k) => k !== "soc.preferences"),
  ).toEqual([]);
  expect(JSON.stringify(state)).not.toMatch(
    /fixture|token=|example\.org|8\.8\.8\.8|192\.0\.2|10\.10\.0/i,
  );
}
test("Private and unsupported indicators omit report links and disabled hash checks stay local", async ({
  page,
}) => {
  const calls = await intercept(page);
  await page.goto("./#settings");
  await page.getByLabel("VirusTotal live", { exact: true }).uncheck();
  await page.getByLabel("CIRCL hashlookup", { exact: true }).uncheck();
  await page.goto("./#intelligence");
  await field(page).fill("www.example.org");
  await button(page, "Analyze").hover();
  await analyze(page, "src=10.10.0.5 dst=www.example.org");
  await expect(page.getByText("Select one indicator to analyze")).toBeVisible();
  await button(page, "10[.]10[.]0[.]5").click();
  await expect(page.getByText("Private", { exact: true })).toBeVisible();
  await expect(page.locator(".intelVerdict h3")).toHaveText("Unknown");
  await expect(page.locator('a[target="_blank"]')).toHaveCount(0);
  await analyze(page, "192.0.2.10");
  await expect(page.getByText("Special", { exact: true })).toBeVisible();
  await analyze(page, "fd01::abcd");
  await expect(page.getByText("Private", { exact: true })).toBeVisible();
  await analyze(page, "abc1".repeat(16));
  await expect(
    page.locator("dl div").filter({ hasText: "Digital signature" }),
  ).toHaveText(/Unknown/);
  await inlineLink(
    page.locator(".intelSummary"),
    "https://www.virustotal.com/gui/file/" + "abc1".repeat(16),
  );
  await expect(page.locator(".intelCircl")).toHaveCount(0);
  await analyze(page, "ef01".repeat(32));
  await openSources(page);
  await expect(card(page, "VirusTotal")).toContainText(/Unsupported/);
  await expect(page.locator('a[target="_blank"]')).toHaveCount(0);
  await checkCompactResults(page);
  await page
    .locator("header")
    .getByRole("button", { name: "Clear All" })
    .click();
  await expect(field(page)).toHaveValue("");
  await checkStorage(page);
  expect(calls).toEqual([]);
});

test("Optional headers and exact team evidence remain local, relay checks require a click", async ({
  page,
}) => {
  const network: string[] = [];
  await intercept(page, async (route, url) => {
    const body = route.request().postData() || "";
    network.push(url.href + " " + body);
    if (url.href === reputationURL.href) {
      const req = JSON.parse(body);
      return route.fulfill({
        headers,
        json: {
          vt: req.vt
            ? { status: "ok", malicious: 0, suspicious: 0, total: 90 }
            : undefined,
          abuse: req.abuse
            ? { status: "ok", score: 9, reports: 1, days: 90 }
            : undefined,
        },
      });
    }
    if (url.href === ipinfoURL.href)
      return route.fulfill({
        headers,
        json: {
          ip: body,
          country: "United States",
          country_code: "US",
          as_name: "Test Network",
        },
      });
    if (url.hostname === "dns.google")
      return route.fulfill({ headers, json: { Status: 0, Answer: [] } });
    if (url.hostname === "api.certspotter.com")
      return route.fulfill({ headers, json: [] });
    return route.fulfill({ headers, json: {} });
  });
  await page.goto("./#settings");
  await page.locator(".teamImport summary").click();
  await page.getByLabel("Local sender export").setInputFiles({
    name: "local.csv",
    mimeType: "text/csv",
    buffer: Buffer.from(
      "SenderFromAddress,ThreatTypes,Timestamp\nspecial.sender@example.org,Phish,2025-01-01",
    ),
  });
  await expect(page.locator(".teamImport")).toContainText("1 address loaded");
  await page.goto("./#intelligence");
  await field(page).fill("special.sender[@]example.org" + " ".repeat(520));
  await expect(field(page)).toHaveAccessibleDescription(
    /Stop Forum Spam receives a hash/,
  );
  const panel = page.locator(".mailExtras");
  await expect(panel).toHaveJSProperty("open", false);
  await panel.locator("summary").click();
  const headersField = page.getByLabel("Email headers", { exact: true });
  await headersField.fill("Bad headers");
  await button(page, "Analyze").click();
  await expect(page.locator(".intelInput [role=alert]")).toBeVisible();
  expect(network).toHaveLength(0);
  await headersField.fill(
    "From: special.sender@example.org\nReply-To: other.sender@anotherdomain.com\nReceived: from privatehost.com [8.8.8.8] by mx.example.org\nAuthentication-Results: mx.example.org; spf=fail; dmarc=fail; dkim=none\n\nBODYMARKER",
  );
  await button(page, "Analyze").click();
  await expect(page.locator(".intelVerdict h3")).toHaveText("Suspicious");
  await expect(page.locator(".teamMatch")).toContainText("1 flagged");
  await expect(page.locator(".mailReport")).toContainText("Reply-To");
  await expect(page.locator(".mailReport")).not.toContainText("BODYMARKER");
  await expect(page.locator(".intelVirus")).toContainText("0 / 90");
  expect(network.join(" ")).not.toContain("8.8.8.8");
  await button(page, "Check relay IP").click();
  await expect(page.locator(".mailRelay")).toContainText("9/100");
  expect(network.join(" ")).not.toMatch(
    /special.sender|anotherdomain|privatehost|BODYMARKER|other.sender|Reply-To|dmarc=fail/i,
  );
  await page.setViewportSize({ width: 360, height: 760 });
  await expect(page.locator(".intelSummary")).toBeVisible();
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth + 1,
    ),
  ).toBe(true);
  await button(page, "Clear All").click();
  await expect(headersField).toHaveCount(0);
  await page.goto("./#settings");
  await expect(page.locator(".teamImport")).not.toContainText("address loaded");
});

test("Default live checks wait for a log selection and send only its public hostname", async ({
  page,
}) => {
  const bodies: unknown[] = [];
  const calls = await intercept(page, async (route, url) => {
    if (url.href !== reputationURL.href) return route.abort();
    bodies.push(JSON.parse(route.request().postData()!));
    await route.fulfill({ headers, json: { vt: { status: "unknown" } } });
  });
  await page.goto("./#intelligence");
  await expect(button(page, "Analyze")).toHaveAccessibleDescription(
    /Change or disable lookup sources/,
  );
  for (const input of [
    "10.0.0.1",
    "192.0.2.1",
    "fe80::1",
    "localhost.local",
    "https://secret.example.org/login",
  ]) {
    await analyze(page, input);
    await expect(page.locator(".intelVerdict h3")).toHaveText("Unknown");
    await expect(page.locator('a[target="_blank"]')).toHaveCount(0);
  }
  await analyze(
    page,
    JSON.stringify({
      source: "10.0.0.1",
      target: "www.example.org",
      note: "private-log-content",
    }),
  );
  const chosen = button(page, "www[.]example[.]org");
  await expect(chosen).toHaveAccessibleDescription(
    /Change or disable lookup sources/,
  );
  await expect(page.locator(".ipDisclosure")).toBeVisible();
  expect(calls).toEqual([]);
  await chosen.click();
  await expect(page.locator(".intelOverview")).toContainText("No report");
  expect(bodies).toEqual([
    { type: "Domain", value: "www.example.org", vt: true, abuse: false },
  ]);
  expect(JSON.stringify(calls)).not.toMatch(
    /10\.0\.0\.1|private-log-content|secret|login|localhost/,
  );
});

test("One Analyze click requests domain evidence in parallel, keeps secrets local, and renders results independently", async ({
  page,
}) => {
  let release!: () => void;
  const pending = new Promise<void>((resolve) => (release = resolve));
  const sent: string[] = [];
  const calls = await intercept(page, async (r, url) => {
    if (url.href === reputationURL.href) {
      sent.push(r.request().postData()!);
      return r.fulfill({ headers, json: { vt: { status: "unknown" } } });
    }
    if (url.hostname === "dns.google") {
      return r.fulfill({
        headers,
        json: {
          Status: 0,
          Answer:
            url.searchParams.get("type") === "A"
              ? [{ type: 1, data: "192.0.2.19" }]
              : [],
        },
      });
    }
    await pending;
    return r.fulfill({ headers, status: 429, json: {} });
  });
  await page.goto("./#intelligence");
  await field(page).fill(
    "https://fixture:pass@www.example.org/hidden?token=fixture#fragment",
  );
  await expect(page.getByRole("combobox", { name: "URL scope" })).toHaveValue(
    "Domain only",
  );
  await page
    .getByRole("combobox", { name: "URL scope" })
    .selectOption("Full public URL");
  expect(calls).toHaveLength(0);
  await button(page, "Analyze").click();
  try {
    await openSources(page);
    await expect(card(page, "Google Public DNS")).toContainText("192.0.2.19");
    await expect(card(page, "Registry RDAP")).toContainText("Loading");
    await expect.poll(() => calls.length).toBe(7);
    expect(sent.map((body) => JSON.parse(body))).toEqual([
      { type: "Domain", value: "www.example.org", vt: true, abuse: false },
    ]);
    expect(
      calls
        .filter((x) => x.hostname === "dns.google")
        .map((x) => x.searchParams.get("type"))
        .sort(),
    ).toEqual(["A", "AAAA", "CNAME", "MX", "TXT"]);
    expect(
      calls.every((x) =>
        [
          "dns.google",
          "rdap.publicinterestregistry.org",
          reputationURL.hostname,
        ].includes(x.hostname),
      ),
    ).toBeTruthy();
    expect(JSON.stringify(calls)).not.toMatch(
      /fixture|pass|hidden|token|fragment|192\.0\.2/,
    );
    expect(
      await page
        .locator('a[target="_blank"]')
        .evaluateAll((links) =>
          links.map((x) => x.getAttribute("href")).join(" "),
        ),
    ).not.toMatch(/fixture|pass|hidden|token|fragment/);
  } finally {
    release();
  }
  await expect(card(page, "Registry RDAP")).toContainText("Quota exceeded");
  await expect(card(page, "Google Public DNS")).toContainText("192.0.2.19");
  await button(page, "Clear All").click();
  await expect(field(page)).toHaveValue("");
  await checkStorage(page);
});

test("A failed request preserves registration and stale responses cannot replace a new analysis", async ({
  page,
}) => {
  let release!: () => void, done!: () => void;
  const gate = new Promise<void>((resolve) => (release = resolve));
  const finished = new Promise<void>((resolve) => (done = resolve));
  const calls = await intercept(page, async (r, url) => {
    if (url.href === reputationURL.href)
      return r.fulfill({ headers, json: { vt: { status: "unknown" } } });
    if (url.hostname === "dns.google") return r.abort();
    if (url.pathname.endsWith("/example.org")) {
      await gate;
      try {
        await r.fulfill({ headers, json: { status: ["stale fixture"] } });
      } catch {
        /* Aborted by the client. */
      } finally {
        done();
      }
      return;
    }
    await r.fulfill({ headers, json: { status: ["current fixture"] } });
  });
  await page.goto("./#intelligence");
  await analyze(page, "example.org");
  try {
    await openSources(page);
    await expect.poll(() => calls.length).toBe(7);
    await expect(card(page, "Google Public DNS")).toContainText("Unavailable");
    await analyze(page, "example.com");
    await openSources(page);
    await expect(card(page, "Registry RDAP")).toContainText("current fixture");
    await expect(card(page, "Google Public DNS")).toContainText("Unavailable");
  } finally {
    release();
  }
  await finished;
  await expect(card(page, "Registry RDAP")).toContainText("current fixture");
  await expect(page.locator("body")).not.toContainText("stale fixture");
});

test("No API key fields or prompts, even with old preferences or disabled sources", async ({
  page,
}) => {
  const calls = await intercept(page);
  await page.addInitScript(() =>
    localStorage.setItem(
      "soc.preferences",
      JSON.stringify({ lite: true, theme: "Light", dns: false }),
    ),
  );
  await page.goto("./#settings");
  await expect(
    page.getByLabel("Google Public DNS", { exact: true }),
  ).not.toBeChecked();
  await expect(page.locator('input[type="password"]')).toHaveCount(0);
  await expect(page.locator("body")).not.toContainText(
    /API key|IPinfo token|token required/i,
  );
  for (const label of [
    "Google Public DNS",
    "GeoJS location & ASN",
    "IPinfo live",
    "VirusTotal live",
    "AbuseIPDB live",
    "DB-IP Lite ranges",
    "IPinfo ranges",
    "IPsum, CINS Army and Feodo Tracker",
  ])
    await page.getByLabel(label, { exact: true }).uncheck();
  await expect(
    page.getByText(
      /Save preferences|Export settings|Import settings|Field mappings|Splunk index/i,
    ),
  ).toHaveCount(0);
  await checkStorage(page);
  await page.goto("./#intelligence");
  await analyze(page, "8.8.8.8");
  await ipLinks(page, "8.8.8.8");
  await checkCompactResults(page);
  await expect(page.locator("body")).not.toContainText(
    /API key|IPinfo token|token required/i,
  );
  await button(page, "Clear All").click();
  await expect(field(page)).toHaveValue("");
  expect(calls).toHaveLength(0);
  await checkStorage(page);
});
test("IPinfo live uses the Worker only after Analyze and avoids a range download", async ({
  page,
}) => {
  const network: string[] = [];
  page.on("request", (r) => {
    if (r.url().includes("/network/")) network.push(r.url());
  });
  const requests: {
    method: string;
    body: string | null;
    headers: Record<string, string>;
  }[] = [];
  const calls = await intercept(page, async (r, url) => {
    if (url.href !== ipinfoURL.href) return r.abort();
    const req = r.request();
    requests.push({
      method: req.method(),
      body: req.postData(),
      headers: await req.allHeaders(),
    });
    return r.fulfill({
      headers,
      json: {
        ip: "8.8.8.8",
        asn: "AS15169",
        as_name: "Live fixture network",
        as_domain: "example.org",
        country_code: "US",
        country: "United States",
        token: "ignore-this-value",
      },
    });
  });
  await page.goto("./#settings");
  await expect(page.getByLabel("IPinfo live", { exact: true })).toBeChecked();
  for (const label of [
    "Google Public DNS",
    "GeoJS location & ASN",
    "VirusTotal live",
    "AbuseIPDB live",
    "DB-IP Lite ranges",
    "IPsum, CINS Army and Feodo Tracker",
  ])
    await page.getByLabel(label, { exact: true }).uncheck();
  await page.goto("./#intelligence");
  await field(page).fill("8[.]8[.]8[.]8");
  expect(calls).toEqual([]);
  await button(page, "Analyze").click();
  await expect(page.locator(".intelCountry")).toContainText("United States");
  const networkPanel = page.locator(".intelOverview > .intelNetwork");
  await expect(networkPanel).toHaveCount(1);
  await expect(networkPanel).toContainText("Network & country · IPinfo");
  await expect(networkPanel).toContainText("Live fixture network");
  await expect(networkPanel.locator(".intelCountry")).toContainText(
    "United States",
  );
  await expect(networkPanel.locator("a.providerLink")).toHaveCount(1);
  await expect(page.locator(".intelSources")).toBeHidden();
  await openSources(page);
  const info = card(page, "IPinfo");
  await expect(info).toHaveCount(1);
  await inlineLink(info.locator("h3"), "https://ipinfo.io/8.8.8.8");
  await expect(info.locator(".accent")).toContainText("Live");
  await expect(
    info.getByRole("link", { name: "IP data by IPinfo" }),
  ).toHaveAttribute("href", "https://ipinfo.io/");
  await expect(info).toContainText("Live fixture network");
  await expect(page.locator(".intelSummary")).toContainText("AS15169");
  await inlineLink(
    page.locator(".intelOverview > div").filter({ hasText: "AS15169" }),
    "https://ipinfo.io/8.8.8.8",
  );
  await expect(page.locator(".intelVerdict h3")).toHaveText("Unknown");
  await expect(page.locator("body")).not.toContainText("ignore-this-value");
  expect(calls.map((url) => url.href)).toEqual([ipinfoURL.href]);
  expect(requests).toHaveLength(1);
  expect(requests[0].method).toBe("POST");
  expect(requests[0].body).toBe("8.8.8.8");
  expect(requests[0].headers["content-type"]).toBe("text/plain");
  expect(Object.keys(requests[0].headers).join(" ")).not.toMatch(
    /authorization|cookie|referer|key|token/i,
  );
  expect(network).toEqual([]);
  await checkStorage(page);
});
test("IPinfo country and GeoJS locality are attributed independently, with keyboard-accessible sources", async ({
  page,
}) => {
  let country = "US";
  await intercept(page, async (r, u) => {
    if (u.href === ipinfoURL.href)
      return country
        ? r.fulfill({
            headers,
            json: {
              ip: r.request().postData(),
              country_code: country,
              country: country === "US" ? "United States" : "Canada",
            },
          })
        : r.abort();
    if (u.hostname === "get.geojs.io")
      return r.fulfill({
        headers,
        json: {
          ip: u.pathname.split("/").at(-1)!.replace(".json", ""),
          country_code: "US",
          country: "United States of America",
          city: "Mountain View",
          region: "California",
          accuracy: 25,
        },
      });
    return r.abort();
  });
  await page.goto("./#settings");
  for (const label of [
    "IPinfo ranges",
    "DB-IP Lite ranges",
    "IPsum, CINS Army and Feodo Tracker",
    "Google Public DNS",
    "VirusTotal live",
    "AbuseIPDB live",
  ])
    await page.getByLabel(label, { exact: true }).uncheck();
  await page.goto("./#intelligence");
  await analyze(page, "8.8.8.8");
  const location = page.locator(".intelCountry");
  await expect(location.locator("small")).toContainText("Country · IPinfo");
  await expect(location.locator("strong")).toHaveText(/United States$/);
  await expect(location).toContainText("Mountain View, California · GeoJS");
  await inlineLink(location, "https://ipinfo.io/8.8.8.8");
  const panel = page.locator(".intelSources");
  const toggle = page.locator(".intelSourcePanel > summary");
  await expect(toggle).toBeVisible();
  await expect(panel).toBeHidden();
  await toggle.press("Enter");
  await expect(panel).toBeVisible();
  await card(page, "GeoJS").locator("summary").click();
  await expect(page.locator("body")).not.toContainText(/radius|IPinfo Lite/i);
  await toggle.press("Space");
  await expect(panel).toBeHidden();
  await toggle.press("Enter");
  country = "CA";
  await analyze(page, "8.8.4.4");
  await expect(location).toContainText("Canada");
  await expect(page.locator(".intelSummary")).toContainText(
    "Sources disagree on country",
  );
  await expect(location).not.toContainText(/Mountain View|California/);
  await expect(panel).toBeHidden();
  country = "";
  await analyze(page, "1.1.1.1");
  await expect(location.locator("small")).toContainText("Country · GeoJS");
  await expect(location).toContainText("Mountain View, California");
});
test("Reputation checks link to source settings, wait for Analyze or Enter and send only the selected IOC", async ({
  page,
}) => {
  const bodies: unknown[] = [];
  const calls = await intercept(page, async (route, url) => {
    if (url.href !== reputationURL.href) return route.abort();
    const request = route.request();
    bodies.push(JSON.parse(request.postData()!));
    const replies = [
      {
        vt: { status: "ok", malicious: 0, suspicious: 0, total: 90 },
        abuse: { status: "ok", score: 0, reports: 0, days: 90 },
      },
      {
        vt: {
          status: "ok",
          malicious: 1,
          suspicious: 2,
          total: 90,
          organization: "Example Network Inc.",
          certificate: "*.sample.example.org",
          observed: 1700000000,
          date: Math.floor(Date.now() / 1000),
        },
        abuse: { status: "ok", score: 50, reports: 23, days: 90 },
        secret: "never-display-this",
      },
      { vt: { status: "limited" } },
      { vt: { status: "unknown" } },
    ];
    await route.fulfill({ headers, json: replies[bodies.length - 1] ?? {} });
  });
  await page.goto("./#settings");
  for (const label of [
    "Google Public DNS",
    "Registry RDAP",
    "GeoJS location & ASN",
    "IPinfo live",
    "IPinfo ranges",
    "DB-IP Lite ranges",
    "IPsum, CINS Army and Feodo Tracker",
    "File hash lists",
    "CIRCL hashlookup",
    "Domain lists",
  ])
    await page.getByLabel(label, { exact: true }).uncheck();
  await page.goto("./#intelligence");
  const summary = page.locator(".intelSummary .intelOverview");
  const verdict = page.locator(".intelVerdict h3");
  await field(page).fill("8.8.8.8");
  await expect(
    page.getByRole("checkbox", { name: /Include VirusTotal/ }),
  ).toHaveCount(0);
  await expect(
    page.getByText(/Change or disable lookup sources/i),
  ).toBeVisible();
  await expect(page.getByText(/Use public indicators only/i)).toHaveCount(0);
  await expect(page.locator(".ipDisclosure a")).toHaveAttribute(
    "href",
    "#settings",
  );
  expect(calls).toEqual([]);
  await button(page, "Analyze").click();
  await expect(
    summary.getByRole("heading", { name: "AbuseIPDB" }),
  ).toBeVisible();
  await expect(
    summary.getByText("0 / 90 malicious", { exact: true }),
  ).toBeVisible();
  await expect(verdict).toHaveText("Unknown");
  await field(page).fill("1.1.1.1");
  expect(calls).toHaveLength(1);
  await field(page).press("Enter");
  await expect(
    summary.getByRole("heading", { name: "VirusTotal" }),
  ).toBeVisible();
  await expect(
    summary.getByText("1 / 90 malicious", { exact: true }),
  ).toBeVisible();
  await expect(summary.locator(".intelAffiliation")).toContainText(
    "Example Network Inc.",
  );
  await expect(summary.locator(".intelAffiliation")).toContainText(
    "sample.example.org",
  );
  await expect(summary.locator(".intelAffiliation")).toContainText(
    "2023-11-14",
  );
  await expect(summary.locator(".intelAffiliation a")).toHaveCount(0);
  await expect(summary).toContainText("50/100");
  await expect(summary).toContainText("23 reports");
  await expect(verdict).toHaveText("Suspicious");
  await inlineLink(
    page
      .locator(".intelOverview > div")
      .filter({ hasText: "1 / 90 malicious" }),
    "https://www.virustotal.com/gui/ip-address/1.1.1.1",
  );
  await inlineLink(
    page.locator(".intelOverview > div").filter({ hasText: "50/100" }),
    "https://www.abuseipdb.com/check/1.1.1.1",
  );
  await expect(summary.locator('a[href*="8.8.8.8"]')).toHaveCount(0);
  await checkCompactResults(page);
  await expect(page.locator("body")).not.toContainText("never-display-this");
  const hash = "abc1".repeat(16);
  await field(page).fill(hash);
  expect(calls).toHaveLength(2);
  await button(page, "Analyze").click();
  await expect(summary).toContainText("Quota exceeded");
  await expect(summary.locator(".intelAffiliation")).toHaveCount(0);
  await inlineLink(summary, "https://www.virustotal.com/gui/file/" + hash);
  await expect(verdict).toHaveText("Unknown");
  await field(page).fill(
    "https://fixture:pass@www.example.org/hidden?token=fixture#fragment",
  );
  expect(calls).toHaveLength(3);
  await button(page, "Analyze").click();
  await expect(summary).toContainText("No report");
  await inlineLink(
    summary,
    "https://www.virustotal.com/gui/domain/www.example.org",
  );
  await expect(summary.locator('a[href*="abuseipdb.com"]')).toHaveCount(0);
  await expect(verdict).toHaveText("Unknown");
  expect(calls.map((url) => url.href)).toEqual(
    Array(4).fill(reputationURL.href),
  );
  expect(bodies).toEqual([
    { type: "IPv4", value: "8.8.8.8", vt: true, abuse: true },
    { type: "IPv4", value: "1.1.1.1", vt: true, abuse: true },
    { type: "SHA-256", value: hash, vt: true, abuse: false },
    { type: "Domain", value: "www.example.org", vt: true, abuse: false },
  ]);
  await checkStorage(page);
});
test("IPinfo falls back to local ranges while blocklist and PTR evidence stay independent", async ({
  page,
}) => {
  const calls = await intercept(page, async (r, u) => {
    if (u.hostname === "get.geojs.io")
      return r.fulfill({
        headers,
        json: {
          ip: "8.8.8.8",
          country: "Test location",
          country_code: "CA",
          asn: 64599,
          organization_name: "Fixture ASN",
          city: "Example city",
          accuracy: 25,
        },
      });
    if (u.hostname === "dns.google")
      return r.fulfill({
        headers,
        json: {
          Status: 0,
          Answer: [{ type: 12, data: "fixture.example.org." }],
        },
      });
    return r.abort();
  });
  let snapshots = 0;
  await page.route(baseURL + "network/reputation.json", async (r) => {
    snapshots++;
    const retrieved = new Date().toISOString();
    await r.fulfill({
      json: {
        version: 1,
        cins: { retrieved, ips: ["8.8.8.8"] },
        feodo: {
          retrieved,
          entries: [
            {
              ip: "8.8.8.8",
              malware: "Fixture",
              firstSeen: "2020-01-01",
              lastOnline: "2020-01-10",
            },
          ],
        },
      },
    });
  });
  let feedLoads = 0;
  await page.route(baseURL + "network/ipsum.txt", async (r) => {
    feedLoads++;
    await r.fulfill({
      body:
        "# IPsum Threat Intelligence Feed\n# Last update: " +
        new Date().toUTCString() +
        "\n8.8.8.8\t2\n",
    });
  });
  await page.goto("./#intelligence");
  await field(page).fill("8.8.8.8");
  expect(calls).toHaveLength(0);
  await button(page, "Analyze").click();
  await openSources(page);
  await expect(card(page, "GeoJS")).toContainText("Fixture ASN");
  await expect(card(page, "IPsum")).toContainText(
    "Listed by 2 contributing blocklists",
  );
  await expect(card(page, "Reverse DNS")).toContainText("fixture.example.org");
  await expect(card(page, "DB-IP Lite")).toContainText(/AS\d+/, {
    timeout: 30000,
  });
  await expect(
    page.getByText(/Sources disagree on country/).first(),
  ).toBeVisible();
  expect(calls.map((x) => x.hostname).sort()).toEqual([
    "dns.google",
    "get.geojs.io",
    ipinfoURL.hostname,
    reputationURL.hostname,
  ]);
  expect(feedLoads).toBe(1);
  await expect(page.locator(".intelVerdict h3")).toHaveText("Suspicious");
  await expect(page.locator(".intelVerdict p")).toContainText(/IPsum|CINS/);
  await expect(card(page, "CINS Army")).toContainText("Listed in CINS Army");
  await expect(card(page, "Feodo Tracker")).toContainText(
    "Historical records only",
  );
  await expect(card(page, "Feodo Tracker")).toContainText("2020-01-10");
  expect(snapshots).toBe(1);
  await expect(card(page, "IPinfo")).toContainText("AS15169", {
    timeout: 30000,
  });
  await expect(card(page, "IPinfo")).toContainText(
    "Local ranges · live unavailable",
  );
  await expect(page.locator(".intelNetwork")).toContainText(
    "Network & country · IPinfo",
  );
  await expect(page.locator(".intelCountry")).not.toContainText("Example city");
  await ipLinks(page, "8.8.8.8");
  await expect(page.locator("body")).not.toContainText(
    /API key|IPinfo token|token required/i,
  );
  await checkStorage(page);
});
test("Existing provider reports render locally with no lookups and no active content", async ({
  page,
}) => {
  const calls = await intercept(page);
  await page.goto("./#intelligence");
  await analyze(
    page,
    JSON.stringify({
      data: {
        type: "file",
        id: "ab21".repeat(16),
        attributes: {
          size: 123,
          names: ["example.bin"],
          signature_info: { verified: "signed" },
          last_analysis_stats: { malicious: 2, undetected: 17, timeout: 1 },
        },
      },
    }),
  );
  await expect(
    page.getByText("2 malicious / 20 total engine results"),
  ).toBeVisible();
  await expect(page.getByText("Signed", { exact: true }).first()).toBeVisible();
  await analyze(
    page,
    JSON.stringify({
      data: {
        ipAddress: "8.8.8.8",
        abuseConfidenceScore: 23,
        reports: [{ comment: "<img src=https://invalid.example/>" }],
      },
    }),
  );
  await expect(page.locator("progress")).toHaveAttribute("value", "23");
  await button(page, "Analyze").click();
  await expect(page.locator("progress")).toHaveAttribute("value", "23");
  await checkCompactResults(page);
  await expect(page.locator("main img")).toHaveCount(0);
  expect(calls).toEqual([]);
});

test("Mobile results keep provider links inline and omit uploads, exports and transfer controls", async ({
  page,
}) => {
  await page.setViewportSize({ width: 375, height: 800 });
  const calls = await intercept(page);
  await page.goto("./#settings");
  for (const label of [
    "Google Public DNS",
    "GeoJS location & ASN",
    "IPinfo live",
    "VirusTotal live",
    "AbuseIPDB live",
  ])
    await page.getByLabel(label, { exact: true }).uncheck();
  await page.goto("./#intelligence");
  await expect(
    page.getByText("View existing reports", { exact: true }),
  ).toHaveCount(0);
  await expect(page.locator('input[type="file"]')).toHaveCount(0);
  await analyze(page, "2001:4860:4860::8888");
  await checkCompactResults(page);
  await ipLinks(page, "2001:4860:4860::8888");
  await page.getByText("Investigation notes", { exact: true }).click();
  await expect(page.locator(".intelSummary pre")).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(
    375,
  );
  await button(page, "Clear All").click();
  await expect(page.locator(".intelSummary")).toHaveCount(0);
  await expect(page.locator("a.providerLink")).toHaveCount(0);
  await analyze(
    page,
    JSON.stringify({
      ip: "8.8.8.8",
      asn: "AS15169",
      as_name: "Fixture ASN",
      country_code: "US",
      country: "United States",
      token: "ignore-this-value",
    }),
  );
  await expect(page.locator(".suppliedGrid")).toContainText("Fixture ASN");
  await expect(page.locator(".suppliedGrid")).not.toContainText(
    "ignore-this-value",
  );
  await checkCompactResults(page);
  await button(page, "Clear All").click();
  await expect(field(page)).toHaveValue("");
  expect(calls).toEqual([]);
  await checkStorage(page);
});

test("Full address and domain list results are separate even when one list fails", async ({
  page,
}) => {
  const { gzipSync } = await import("node:zlib");
  const { createHash } = await import("node:crypto");
  const url = "https://example.org/Example";
  const paths: string[] = [];
  const calls = await intercept(page);
  await page.route(baseURL + "network/**", async (route) => {
    const path = new URL(route.request().url()).pathname.split("/").at(-1)!;
    paths.push(path);
    if (path === "url.idx")
      return route.fulfill({ status: 503, body: "unavailable" });
    if (path === "phishing.idx") {
      const id = createHash("sha256").update(url).digest("base64");
      const header = JSON.stringify({
        version: 1,
        kind: "phishing",
        date: new Date().toISOString(),
        count: 1,
      });
      return route.fulfill({ body: gzipSync(header + "\n" + id + "\n") });
    }
    await route.continue();
  });
  await page.goto("./#settings");
  for (const label of [
    "Google Public DNS",
    "Registry RDAP",
    "VirusTotal live",
    "CIRCL hashlookup",
  ])
    await page.getByLabel(label, { exact: true }).uncheck();
  await page.goto("./#intelligence");
  await field(page).fill(url);
  expect(paths).toEqual([]);
  await button(page, "Analyze").click();
  await openSources(page);
  await expect(card(page, "HaGeZi TIF Mini")).toContainText(/Source date/i, {
    timeout: 30000,
  });
  await expect(card(page, "TweetFeed · domain")).toContainText(/Source date/i, {
    timeout: 30000,
  });
  await expect(card(page, "Phishing.Database")).toHaveCount(0);
  await page
    .getByLabel("URL scope", { exact: true })
    .selectOption("Full public URL");
  await button(page, "Analyze").click();
  await openSources(page);
  await expect(card(page, "Phishing.Database")).toContainText(
    "Exact URL listed for phishing",
  );
  await inlineLink(
    page.locator(".intelSummary"),
    "https://www.virustotal.com/gui/domain/example.org",
  );
  await inlineLink(
    page.locator(".intelSummary"),
    "https://www.virustotal.com/gui/home/search",
  );
  await expect(card(page, "TweetFeed · URL")).toContainText("Unavailable");
  await expect(page.locator(".finding.listed")).toHaveCount(1);
  await expect(page.locator(".intelVerdict h3")).toHaveText("Malicious");
  await expect(page.locator(".intelVerdict p")).toContainText(
    "Phishing.Database",
  );
  await field(page).fill(url.toLowerCase());
  await page
    .getByLabel("URL scope", { exact: true })
    .selectOption("Full public URL");
  await button(page, "Analyze").click();
  await openSources(page);
  await expect(card(page, "Phishing.Database")).toContainText("No match");
  await analyze(page, "ab12".repeat(10));
  await openSources(page);
  await expect(card(page, "ESET Research")).toContainText("SHA-1", {
    timeout: 30000,
  });
  await expect(card(page, "TweetFeed · file")).toHaveCount(0);
  await analyze(page, "ff12".repeat(8));
  await openSources(page);
  await expect(card(page, "TweetFeed · file")).toContainText(/Source date/i, {
    timeout: 30000,
  });
  await expect(card(page, "ESET Research")).toContainText("MD5", {
    timeout: 30000,
  });
  expect([...new Set(paths)].sort()).toEqual([
    "domain.idx",
    "file.idx",
    "hashes.json",
    "phishing.idx",
    "tif.mini-onlydomains.txt",
    "url.idx",
  ]);
  expect(calls).toEqual([]);
  await checkStorage(page);
});

test("Indicator hides scrollbar controls while preserving keyboard scrolling", async ({
  page,
}) => {
  const calls = await intercept(page);
  await page.setViewportSize({ width: 375, height: 812 });
  await page.goto("./#intelligence");
  const input = field(page);
  for (const width of [1366, 375, 320]) {
    await page.setViewportSize({ width, height: 812 });
    for (const value of ["", "example.org", ""]) {
      await input.fill(value);
      await expect(input).toHaveCSS("scrollbar-width", "none");
      await expect
        .poll(() => input.evaluate((el) => el.scrollHeight - el.clientHeight))
        .toBe(0);
    }
  }
  const lines = "example.org\n".repeat(50) + "example.net";
  await input.fill(lines);
  const scrollTop = () => input.evaluate((el) => el.scrollTop);
  await input.press("Control+Home");
  await expect(input).toHaveJSProperty("selectionStart", 0);
  const firstLine = await scrollTop();
  expect(firstLine).toBeLessThan(
    await input.evaluate((el) => parseFloat(getComputedStyle(el).lineHeight)),
  );
  await input.press("Control+End");
  await expect(input).toHaveJSProperty("selectionStart", lines.length);
  await expect.poll(scrollTop).toBeGreaterThan(firstLine);
  await expect(input).toHaveValue(lines);
  expect(calls).toEqual([]);
});

test("File identity and signature are independent of the verdict, with aliases collapsed", async ({
  page,
}) => {
  const name = "VuzeBittorrentClientInstaller.exe";
  const names = Array.from(
    { length: 53 },
    (_, i) => "alternate-" + i + "-".repeat(84) + ".exe",
  );
  await intercept(page, async (r, url) => {
    if (url.href !== reputationURL.href) return r.abort();
    return r.fulfill({
      headers,
      json: {
        vt: {
          status: "ok",
          total: 90,
          suspicious: 0,
          malicious: 1,
          name,
          names: [name, ...names, names[0]],
          verified: "Signed",
          signers: ["Azureus Software, Inc.", "VeriSign"],
          counterSigners: ["Symantec"],
          signedDate: "10:42 PM 02/13/2016",
          product: "Vuze Stub Installer",
          signerStatus: "Certificate chain is not time valid.",
        },
      },
    });
  });
  await page.goto("./#settings");
  await page.getByLabel("CIRCL hashlookup", { exact: true }).uncheck();
  await page.goto("./#intelligence");
  await expect(field(page)).toHaveCSS("resize", "none");
  await analyze(page, "abc2".repeat(16));
  const profile = page.locator(".intelProfile");
  for (const value of [
    name,
    "Signed by Azureus Software, Inc.",
    "not time valid",
    "Vuze Stub Installer",
    "02/13/2016",
  ])
    await expect(profile).toContainText(value);
  await expect(profile.getByText("Signed", { exact: true })).toBeVisible();
  await expect(page.locator(".intelVerdict h3")).toHaveText("Suspicious");
  const aliases = profile.locator("details").filter({ hasText: "Other names" });
  for (const width of [320, 375, 1280]) {
    await page.setViewportSize({ width, height: 840 });
    await expect
      .poll(() =>
        field(page).evaluate((el) => el.scrollHeight - el.clientHeight),
      )
      .toBeLessThanOrEqual(1);
    expect(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth,
      ),
    ).toBe(true);
  }
  await expect(aliases.locator("summary")).toHaveText("Other names (53)");
  await expect(aliases.locator("li").first()).toBeHidden();
  await aliases.locator("summary").click();
  await expect(aliases.locator("li")).toHaveCount(53);
  await aliases.getByRole("searchbox").fill("alternate-51");
  await expect(aliases.locator("li")).toHaveCount(1);
  await profile.getByText("Signature & file details").click();
  await expect(profile.getByText("Symantec")).toBeVisible();
  await analyze(page, "beef".repeat(16));
  await expect(aliases.locator("summary")).toBeVisible();
  await expect(aliases.locator("li").first()).toBeHidden();
  await field(page).fill("example.org");
  await expect(profile).toHaveCount(0);
});
test("CIRCL adds only new file context alongside VirusTotal and cannot override a detection", async ({
  page,
}) => {
  const hash = "ab12".repeat(16);
  const name = "FixtureSetup.exe",
    alias = "Installer.exe",
    product = "Fixture Application";
  const sent: unknown[] = [];
  const calls = await intercept(page, async (r, url) => {
    if (url.href === reputationURL.href)
      return r.fulfill({
        headers,
        json: {
          vt: {
            status: "ok",
            total: 72,
            malicious: 3,
            suspicious: 0,
            name,
            names: [alias],
            product,
          },
        },
      });
    if (url.href !== circlURL.href) return r.abort();
    sent.push(JSON.parse(r.request().postData()!));
    return r.fulfill({
      headers,
      json: {
        "SHA-256": hash.toUpperCase(),
        FileName: alias,
        source: "NIST NSRL",
        "hashlookup:trust": 85,
        ProductCode: { ProductName: product, ProductVersion: "9.8.7" },
        privateNote: "never-display-this",
      },
    });
  });
  await page.goto("./#settings");
  await expect(
    page.getByLabel("CIRCL hashlookup", { exact: true }),
  ).toBeChecked();
  await page.getByLabel("File hash lists", { exact: true }).uncheck();
  await page.goto("./#intelligence");
  await field(page).fill(hash.toUpperCase());
  await expect(button(page, "Analyze")).toHaveAccessibleDescription(
    /lookup sources/i,
  );
  expect(calls).toEqual([]);
  await button(page, "Analyze").click();
  const circl = page.locator(".intelSummary .intelCircl");
  await expect(circl).toBeVisible();
  for (const value of ["CIRCL hashlookup", "85", "9.8.7"])
    await expect(circl).toContainText(value);
  await expect(page.locator(".intelProfile")).toContainText(name);
  for (const value of [name, alias, product, "never-display-this", hash])
    await expect(circl).not.toContainText(value, { ignoreCase: true });
  await expect(page.locator(".intelVerdict h3")).toHaveText("Suspicious");
  await expect(
    page.locator('a[href*="hashlookup.circl.lu/lookup/"]'),
  ).toHaveCount(0);
  expect(sent).toEqual([{ type: "SHA-256", value: hash }]);
  expect(calls.map((u) => u.href).sort()).toEqual(
    [circlURL.href, reputationURL.href].sort(),
  );
  await checkStorage(page);
});

test("CIRCL works independently and distinguishes no match from failures", async ({
  page,
}) => {
  const md5 = "a1bf".repeat(8),
    sha1 = "a1bf".repeat(10),
    sha256 = "a1bf".repeat(16),
    mismatch = "abcd".repeat(16);
  const sent: unknown[] = [];
  const calls = await intercept(page, async (r, url) => {
    if (url.href !== circlURL.href) return r.abort();
    const body = JSON.parse(r.request().postData()!);
    sent.push(body);
    if (body.value === mismatch)
      return r.fulfill({
        headers,
        json: { "SHA-256": sha256, FileName: "WrongFile.exe" },
      });
    if (body.value === md5)
      return r.fulfill({
        headers,
        json: {
          MD5: md5,
          FileName: "UniqueFixture.exe",
          "hashlookup:trust": 50,
          source: "NSRL",
        },
      });
    return r.fulfill({
      headers,
      status: body.value === sha1 ? 404 : 503,
      json: {},
    });
  });
  await page.goto("./#settings");
  for (const label of ["VirusTotal live", "File hash lists"])
    await page.getByLabel(label, { exact: true }).uncheck();
  await page.goto("./#intelligence");
  const circl = page.locator(".intelSummary .intelCircl");
  await analyze(page, md5);
  await expect(circl).toContainText("UniqueFixture.exe");
  await expect(page.locator(".intelVerdict h3")).toHaveText("Unknown");
  await analyze(page, sha1);
  await expect(circl).toContainText("No match");
  await expect(circl).not.toContainText("UniqueFixture.exe");
  await analyze(page, sha256);
  await expect(circl).toContainText("Unavailable");
  await expect(circl).not.toContainText("No match");
  await analyze(page, mismatch);
  await expect(circl).toContainText("Unavailable");
  await expect(circl).not.toContainText("WrongFile.exe");
  await analyze(page, "a1bf".repeat(32));
  await expect(circl).toHaveCount(0);
  expect(sent).toEqual([
    { type: "MD5", value: md5 },
    { type: "SHA-1", value: sha1 },
    { type: "SHA-256", value: sha256 },
    { type: "SHA-256", value: mismatch },
  ]);
  expect(calls).toHaveLength(4);
});

test("Disabling IPinfo during DNS cancels the old lookup and preserves the indicator", async ({
  page,
}) => {
  let release!: () => void;
  const pending = new Promise<void>((resolve) => (release = resolve));
  const calls = await intercept(page, async (r, url) => {
    if (url.hostname !== "dns.google") return r.abort();
    const ipv4 = url.searchParams.get("type") === "A";
    if (ipv4) await pending;
    return r.fulfill({
      headers,
      json: { Status: 0, Answer: ipv4 ? [{ type: 1, data: "8.8.8.8" }] : [] },
    });
  });
  await page.goto("./#settings");
  await page.getByLabel("IPinfo ranges", { exact: true }).uncheck();
  await page.goto("./#intelligence");
  await analyze(page, "example.org");
  await expect
    .poll(() => calls.filter((u) => u.hostname === "dns.google").length)
    .toBe(5);
  await button(page, "Switch theme").click();
  await expect(page.locator(".intelSummary")).toBeVisible();
  await page.goto("./#settings");
  await page.getByLabel("IPinfo live", { exact: true }).uncheck();
  release();
  await page.goto("./#intelligence");
  await expect(field(page)).toHaveValue("example.org");
  await expect(page.locator(".intelSummary")).toHaveCount(0);
  await button(page, "Analyze").click();
  await expect(page.locator(".intelProfile")).toContainText("8.8.8.8");
  expect(calls.some((u) => u.href === ipinfoURL.href)).toBe(false);
});

test("Domains and URL hosts distinguish registration, certificate, resolved IPs and network", async ({
  page,
}) => {
  const sent: string[] = [];
  const calls = await intercept(page, async (r, u) => {
    if (u.href === reputationURL.href) {
      sent.push(r.request().postData()!);
      return r.fulfill({
        headers,
        json: {
          vt: {
            status: "ok",
            total: 90,
            suspicious: 0,
            malicious: 0,
            organization:
              sent.length === 1 ? "Example Registrant" : "628983377a05fb4c",
            certificate: "*.example.org",
            issuer: "Example CA",
            validFrom: "2025-10-01",
            validTo: "2026-10-01",
            subjectOrg: "Example Subject",
            ips: ["8.8.8.8", "1.1.1.1"],
          },
        },
      });
    }
    if (u.hostname === "dns.google")
      return r.fulfill({
        headers,
        json: {
          Status: 0,
          Answer: [
            { type: 1, data: "10.0.0.1" },
            { type: 1, data: "8.8.8.8" },
            { type: 28, data: "2606:4700:4700::1111" },
          ],
        },
      });
    if (u.href === ipinfoURL.href) {
      expect(r.request().postData()).toBe("8.8.8.8");
      return r.fulfill({
        headers,
        json: { ip: "8.8.8.8", asn: "AS15169", as_name: "Google LLC" },
      });
    }
    return r.abort();
  });
  await page.goto("./#intelligence");
  await expect(page.locator(".heading p")).toContainText("Domain/URL");
  await expect(field(page)).toHaveAttribute("placeholder", /Domain\/URL/);
  for (const input of [
    "example.org",
    "https://example.org/private?token=fixture",
  ]) {
    await analyze(page, input);
    await expect(page.locator(".intelTitle span")).toContainText(
      "Domain/URL ·",
    );
    await expect(
      page.getByText("Domain/URL details", { exact: true }),
    ).toBeVisible();
    await expect(page.getByLabel("URL scope", { exact: true })).toHaveCount(
      input.startsWith("https://") ? 1 : 0,
    );
    const profile = page.locator(".intelProfile");
    for (const value of [
      "Example Subject",
      "*.example.org",
      "Example CA",
      "2026-10-01",
      "Google LLC",
      "2606:4700:4700::1111",
      "1.1.1.1",
    ])
      await expect(profile).toContainText(value);
    await expect(profile).not.toContainText("628983377a05fb4c");
    if (input === "example.org")
      await expect(profile).toContainText("Example Registrant");
    else await expect(profile).not.toContainText("Example Registrant");
    await inlineLink(profile, "https://ipinfo.io/8.8.8.8");
  }
  expect(calls.filter((u) => u.hostname === "dns.google")).toHaveLength(10);
  expect(calls.filter((u) => u.href === ipinfoURL.href)).toHaveLength(2);
  expect([...calls.map((u) => u.href), ...sent].join(" ")).not.toMatch(
    /private|fixture/,
  );
});
test("Sender-only checks keep the mailbox private and scope related-IP enrichment", async ({
  page,
}) => {
  const seen: string[] = [];
  const bodies: unknown[] = [];
  const domain = "example.org";
  await intercept(page, async (route, url) => {
    const data = route.request().postData() || "";
    seen.push(decodeURIComponent(url.href) + data);
    if (url.pathname === "/v1/forum-spam") {
      expect(data).toBe(
        createHash("md5")
          .update("confidential.tag+private@example.org")
          .digest("hex"),
      );
      return route.fulfill({
        headers,
        json: { reported: true, count: 6, lastSeen: "2025-08-01" },
      });
    }
    if (url.href === reputationURL.href) {
      const req = JSON.parse(data);
      bodies.push(req);
      return route.fulfill({
        headers,
        json: req.vt
          ? { vt: { status: "ok", total: 90, malicious: 0, suspicious: 0 } }
          : { abuse: { status: "ok", score: 13, reports: 3, days: 90 } },
      });
    }
    if (url.href === ipinfoURL.href)
      return route.fulfill({
        headers,
        json: {
          ip: "8.8.8.8",
          country_code: "US",
          country: "United States",
          asn: "AS15169",
          as_name: "Example network",
        },
      });
    if (url.hostname === "dns.google") {
      const dmarc = url.searchParams.get("name")?.startsWith("_dmarc.");
      const answers = {
        A: [
          { type: 1, data: "192.168.1.1" },
          { type: 1, data: "8.8.8.8" },
        ],
        MX: [{ type: 15, data: "10 mx.example.org." }],
        TXT: [{ type: 16, data: dmarc ? "v=DMARC1; p=reject" : "v=spf1 -all" }],
      };
      const q = url.searchParams.get("type") as keyof typeof answers;
      return route.fulfill({
        headers,
        json: { Status: 0, Answer: answers[q] || [] },
      });
    }
    return route.fulfill({
      headers,
      json: {
        events: [{ eventAction: "registration", eventDate: "2002-01-01" }],
        entities: [
          {
            roles: ["registrant"],
            vcardArray: ["vcard", [["org", {}, "text", "Example Network"]]],
          },
        ],
      },
    });
  });
  await page.goto("./#intelligence");
  await analyze(page, "confidential.tag+private[@]example[.]org");
  const details = page.locator(".emailChecks");
  await expect(details.locator("[data-email-check]")).toHaveCount(29);
  await expect(details).toHaveJSProperty("open", false);
  await expect(page.locator(".exactAddress")).toContainText(
    "6 reports · last seen 2025-08-01",
  );
  await expect(page.locator(".intelVerdict h3")).toHaveText("Suspicious");
  await expect(page.locator(".intelVerdict")).toContainText("Stop Forum Spam");
  await expect(page.locator(".emailOverview")).toContainText("13/100");
  await expect(page.locator(".emailOverview")).toContainText("Example Network");
  await expect(page.locator(".mailPolicy")).toContainText("Reject");
  await details.locator("summary").click();
  await expect(details).toContainText("8.8.8.8");
  await expect(details).not.toContainText("192.168.");
  expect(bodies).toEqual([
    { type: "Domain", value: domain, vt: true, abuse: false },
    { type: "IPv4", value: "8.8.8.8", vt: false, abuse: true },
  ]);
  expect(seen.join(" ")).not.toMatch(/confidential|private|@/i);
  await page.locator(".ipDisclosure a").click();
  for (const label of [
    "Google Public DNS",
    "VirusTotal live",
    "Registry RDAP",
    "Cert Spotter · sender domains",
    "Stop Forum Spam · exact email",
    "Sefinek · exact email",
  ])
    await page.getByLabel(label, { exact: true }).uncheck();
  await page.goto("./#intelligence");
  const before = seen.length;
  await analyze(page, "alias@micros0ft-alert.com");
  await expect(page.locator(".intelVerdict h3")).toHaveText("Suspicious");
  await expect(page.locator(".intelVerdict")).toContainText("lookalike");
  await expect(page.locator(".mailPolicy")).toContainText("Disabled");
  await expect(page.locator(".exactAddress")).toContainText("Disabled");
  expect(seen).toHaveLength(before);
});
