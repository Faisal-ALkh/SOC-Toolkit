import { baseURL } from "./target";
import { test, expect, type Page, type Route } from "@playwright/test";

const field = (page: Page) =>
  page.getByRole("textbox", { name: "Indicator", exact: true });
const button = (page: Page, name: string) =>
  page.getByRole("button", { name, exact: true });
const card = (page: Page, name: string) =>
  page
    .locator("section")
    .filter({ has: page.getByRole("heading", { name, exact: true }) });
const headers = {
  "access-control-allow-origin": "*",
  "access-control-allow-headers": "authorization",
  "access-control-allow-methods": "GET, OPTIONS",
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
test("Typing, selecting an IOC from logs, private IPs, hashes and transfer to Sweep do not call providers", async ({
  page,
}) => {
  const calls = await intercept(page);
  await page.goto("./#intelligence");
  await field(page).fill("www.example.org");
  await button(page, "Analyze").hover();
  await analyze(page, "src=10.10.0.5 dst=www.example.org");
  await expect(page.getByText("Select one indicator to analyze")).toBeVisible();
  await button(page, "10[.]10[.]0[.]5").click();
  await expect(page.getByText("Private", { exact: true })).toBeVisible();
  await analyze(page, "192.0.2.10");
  await expect(page.getByText("Special", { exact: true })).toBeVisible();
  await analyze(page, "abc1".repeat(16));
  await expect(
    page.locator("dl div").filter({ hasText: "Digital signature" }),
  ).toHaveText(/Unknown/);
  await expect(
    page.locator('a[href*="virustotal.com/gui/file/"]'),
  ).toHaveAttribute("rel", /noreferrer/);
  await analyze(page, "ef01".repeat(32));
  await expect(card(page, "VirusTotal")).toContainText(/Unsupported/);
  await button(page, "Send to IOC Sweep").click();
  await expect(
    page.getByRole("textbox", { name: "Indicators", exact: true }),
  ).toHaveValue("ef01".repeat(32));
  await page
    .locator("header")
    .getByRole("button", { name: "Clear All" })
    .click();
  await expect(
    page.getByRole("textbox", { name: "Indicators", exact: true }),
  ).toHaveValue("");
  await checkStorage(page);
  expect(calls).toEqual([]);
});

test("One Analyze click requests domain evidence in parallel, keeps secrets local, and renders results independently", async ({
  page,
}) => {
  let release!: () => void;
  const pending = new Promise<void>((resolve) => (release = resolve));
  const calls = await intercept(page, async (r, url) => {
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
    await expect(card(page, "Google Public DNS")).toContainText("192.0.2.19");
    await expect(card(page, "Registry RDAP")).toContainText("Loading");
    await expect.poll(() => calls.length).toBe(6);
    expect(
      calls
        .filter((x) => x.hostname === "dns.google")
        .map((x) => x.searchParams.get("type"))
        .sort(),
    ).toEqual(["A", "AAAA", "CNAME", "MX", "TXT"]);
    expect(
      calls.every((x) =>
        ["dns.google", "rdap.publicinterestregistry.org"].includes(x.hostname),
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
    await expect.poll(() => calls.length).toBe(6);
    await expect(card(page, "Google Public DNS")).toContainText("Unavailable");
    await analyze(page, "example.com");
    await expect(card(page, "Registry RDAP")).toContainText("current fixture");
    await expect(card(page, "Google Public DNS")).toContainText("Unavailable");
  } finally {
    release();
  }
  await finished;
  await expect(card(page, "Registry RDAP")).toContainText("current fixture");
  await expect(page.locator("body")).not.toContainText("stale fixture");
});

test("IPinfo Lite uses a session token only on the supported endpoint, and Clear All removes it", async ({
  page,
}) => {
  let authorized = false;
  const calls = await intercept(page, async (r) => {
    authorized =
      (await r.request().headerValue("authorization")) ===
      "Bearer fixture-session";
    await r.fulfill({
      headers,
      json: {
        country: "Canada",
        country_code: "CA",
        asn: "AS64512",
        as_name: "Fixture network",
      },
    });
  });
  await page.goto("./#settings");
  for (const label of [
    "Google Public DNS",
    "GeoJS location & ASN",
    "DB-IP Lite ranges",
    "IPsum blocklists",
  ])
    await page.getByLabel(label, { exact: true }).uncheck();
  await page.getByLabel("IPinfo Lite token").fill("fixture-session");
  await page.getByLabel("Splunk index", { exact: true }).fill("fixture_index");
  await button(page, "Save preferences").click();
  await checkStorage(page);
  await page.goto("./#intelligence");
  await field(page).fill("8.8.8.8");
  expect(calls).toHaveLength(0);
  await button(page, "Analyze").click();
  await expect(card(page, "IPinfo Lite")).toContainText("Fixture network");
  expect(authorized).toBeTruthy();
  expect(calls.map((x) => x.href)).toEqual([
    "https://api.ipinfo.io/lite/8.8.8.8",
  ]);
  await expect(page.locator("body")).not.toContainText("fixture-session");
  await checkStorage(page);
  await button(page, "Clear All").click();
  await analyze(page, "8.8.8.8");
  await expect(card(page, "IPinfo Lite")).toContainText("Token required");
  await page.goto("./#settings");
  await expect(page.getByLabel("IPinfo Lite token")).toHaveValue("");
  expect(calls).toHaveLength(1);
  await checkStorage(page);
});
test("Keyless IP shows independent attribution, blocklist evidence, PTR and quota status", async ({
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
    if (u.hostname === "raw.githubusercontent.com")
      return r.fulfill({
        headers,
        body:
          "# IPsum Threat Intelligence Feed\n# Last update: " +
          new Date().toUTCString() +
          "\n8.8.8.8\t2\n",
      });
    return r.abort();
  });
  await page.goto("./#intelligence");
  await field(page).fill("8.8.8.8");
  expect(calls).toHaveLength(0);
  await button(page, "Analyze").click();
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
  expect(calls).toHaveLength(3);
  expect(
    calls.find((u) => u.hostname === "raw.githubusercontent.com")?.href,
  ).not.toContain("8.8.8.8");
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
  await expect(
    page.getByText("Present but unverified", { exact: true }).first(),
  ).toBeVisible();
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
  await expect(button(page, "Copy Summary")).toBeVisible();
  await expect(page.locator("img")).toHaveCount(0);
  expect(calls).toEqual([]);
});
