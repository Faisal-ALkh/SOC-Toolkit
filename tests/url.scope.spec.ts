import { expect, test, type Locator, type Page } from "@playwright/test";
import { createHash } from "node:crypto";
import { gzipSync } from "node:zlib";

const reset =
  "https://account.example.com/password/reset?token=DummyResetMarker";
const publicFile = "https://www.example.com/download/software.exe";
const redirect =
  "https://example.com/redirect?url=https://fake-login.example.net/signin";
const account = "ab12".repeat(8);
const phishingPage = "http://testsafebrowsing.appspot.com/s/phishing.html";
const scenarios = [
  {
    name: "public phishing test under a short route gets the full URL and domain",
    value: phishingPage,
    targets: [phishingPage, "testsafebrowsing.appspot.com"],
    label: "Full URL",
  },
  {
    name: "public page keeps an email private even in a short route",
    value: phishingPage + "?email=DummyRecipient@example.org",
    targets: [phishingPage, "testsafebrowsing.appspot.com"],
    label: "Sanitized URL",
  },
  {
    name: "private sharing code under a short route stays local",
    value: "https://example.org/s/a8F92kLm7xQp39",
    targets: ["example.org"],
    label: "Domain",
  },
  {
    name: "public download",
    value: publicFile,
    targets: [publicFile, "www.example.com", "example.com"],
    label: "Full URL",
  },
  {
    name: "email removed from the invoice lookup",
    value:
      "https://portal.example.com/invoice/view?email=DummyRecipient@example.org",
    targets: [
      "https://portal.example.com/invoice/view",
      "portal.example.com",
      "example.com",
    ],
    label: "Sanitized URL",
  },
  {
    name: "reset token stays local and the original still matches the local feed",
    value: reset,
    targets: [
      "https://account.example.com/password/reset",
      "account.example.com",
      "example.com",
    ],
    label: "Sanitized URL",
  },
  {
    name: "account dashboard path stays entirely local",
    value:
      "https://dash.example.com/" +
      account +
      "/workers/services/view/DummyWorker/production/settings",
    targets: ["dash.example.com", "example.com"],
    label: "subdomain",
  },
  {
    name: "short reset token stays in the browser",
    value: "https://example.org/reset-password/qasecret",
    targets: ["example.org"],
    label: "Domain",
  },
  {
    name: "common redirect aliases trigger separate public reports",
    value: "https://example.org/go?returnUrl=https://www.example.com/docs",
    targets: [
      "https://example.org/go?returnUrl=https://www.example.com/docs",
      "example.org",
      "https://www.example.com/docs",
      "www.example.com",
      "example.com",
    ],
    label: "Redirect URL",
  },
  {
    name: "external redirect analyzed independently",
    value: redirect,
    targets: [
      redirect,
      "example.com",
      "https://fake-login.example.net/signin",
      "fake-login.example.net",
      "example.net",
    ],
    label: "Redirect URL",
  },
  {
    name: "encoded destination token redacted in both lookups",
    value:
      "https://example.com/redirect?next=" +
      encodeURIComponent(
        "https://portal.example.com/login?token=DummyNestedMarker",
      ),
    targets: [
      "https://example.com/redirect",
      "example.com",
      "https://portal.example.com/login",
      "portal.example.com",
    ],
    label: "Sanitized redirect",
  },
];

// Replay the five public examples with deterministic engine totals. The
// regression is about lookup scope and verdict logic, not vendor freshness.
const eicar = "https://secure.eicar.org/eicar.com.txt";
const wicar = "https://www.wicar.org/test-malware.html";
const wrapper = "https://www.google.com/url?url=" + encodeURIComponent(eicar);
for (const [title, input, flagged, score, total, verdict, label] of [
  ["complete URL", eicar, eicar, 9, 3, "Malicious", "Full URL"],
  [
    "email",
    wicar + "?email=analyst@example.org",
    wicar,
    1,
    3,
    "Suspicious",
    "Sanitized URL",
  ],
  [
    "token",
    eicar + "?token=DEMO_ONLY",
    eicar,
    9,
    3,
    "Suspicious",
    "Sanitized URL",
  ],
  [
    "public short route",
    phishingPage,
    phishingPage,
    11,
    2,
    "Malicious",
    "Full URL",
  ],
  ["embedded destination", wrapper, eicar, 9, 6, "Malicious", "Redirect URL"],
] as const)
  test("Defanged URL regression · " + title, async ({ page, baseURL }) => {
    const { reports, requests } = await openTool(
      page,
      baseURL!,
      flagged,
      score,
    );
    const raw = input.replace(/^https?:\/\/[^/]+/, (host) =>
      host.replace("http", "hxxp").replace(":", "[:]").replaceAll(".", "[.]"),
    );
    await analyze(page, raw);
    const results = page.locator(".urlResults");
    await expect(results.locator(".engineScores")).toHaveCount(total);
    await expect(page.locator(".intelVerdict h3")).toHaveText(verdict);
    const row = results.locator(".vtRow").filter({ hasText: label });
    await expect(row).toContainText(
      score + " / " + (score > 1 ? 93 : 92) + " malicious",
    );
    expect(reports).toHaveLength(total);
    expect(reports.some((r) => r.value === flagged)).toBe(true);
    expect(requests.join(" ")).not.toMatch(/DEMO_ONLY|analyst(@|%40)example/i);
  });

// Keep sample URLs and email addresses inside the test browser, including when
// exercising the deployed application. Only the application's own assets load.
async function openTool(
  page: Page,
  baseURL: string,
  flagged: string,
  score = 1,
) {
  const requests: string[] = [];
  const reports: {
    value: string;
    type: string;
    vt: boolean;
    abuse: boolean;
  }[] = [];
  const headers = { "access-control-allow-origin": "*" };
  await page.route("**/*", async (route) => {
    const req = route.request();
    const u = new URL(req.url());
    const body = req.postData() || "";
    requests.push([u.href, body, JSON.stringify(req.headers())].join(" "));
    if (u.href.startsWith(baseURL)) {
      if (u.pathname.endsWith("/network/phishing.idx")) {
        const header = {
          kind: "phishing",
          version: 1,
          count: 1,
          date: new Date().toISOString(),
        };
        const key = createHash("sha256").update(reset).digest("base64");
        return route.fulfill({
          body: gzipSync(JSON.stringify(header) + "\n" + key + "\n"),
        });
      }
      if (u.pathname.includes("/network/"))
        return route.fulfill({ status: 404 });
      return route.continue();
    }
    if (req.method() === "OPTIONS")
      return route.fulfill({
        status: 204,
        headers: {
          ...headers,
          "access-control-allow-methods": "POST, GET",
          "access-control-allow-headers": "content-type",
        },
      });
    if (u.pathname === "/v1/reputation") {
      const query = req.postDataJSON();
      if (query.vt) reports.push(query);
      const hit = query.value === flagged;
      const vt = query.vt
        ? {
            status: "ok",
            total: hit && score > 1 ? 93 : 92,
            malicious: hit ? score : 0,
            suspicious: hit ? 1 : 0,
            vendors: hit
              ? { malicious: ["Red Engine"], suspicious: ["Amber Engine"] }
              : undefined,
            organization: "Registrant " + query.value,
            certificate: query.value,
            issuer: "Fixture CA",
            validFrom: "2025-01-10",
            validTo: "2026-01-10",
            ips: ["1.1.1.1"],
            id: "a".repeat(64),
          }
        : undefined;
      return route.fulfill({
        headers,
        json: { vt, abuse: { status: "ok", days: 90, score: 0, reports: 0 } },
      });
    }
    if (u.hostname === "dns.google")
      return route.fulfill({
        headers,
        json: {
          Status: 0,
          Answer: [
            { type: 1, data: "8.8.8.8" },
            { type: 28, data: "2001:4860:4860::8888" },
          ],
        },
      });
    if (u.pathname === "/v1/ipinfo")
      return route.fulfill({
        headers,
        json: { ip: body, asn: "AS15169", as_name: "Fixture Network" },
      });
    return route.fulfill({ headers, json: {} });
  });
  await page.goto("./#intelligence");
  return { reports, requests };
}

async function analyze(page: Page, value: string) {
  await page.getByLabel("Indicator", { exact: true }).fill(value);
  await expect(page.getByLabel("URL scope", { exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: "Analyze", exact: true }).click();
}

async function vendors(scope: Locator) {
  const red = scope.locator(".engineScores .vtBad");
  const amber = scope.locator(".engineScores .vtWarning");
  await expect(red).toHaveText("1 / 92 malicious");
  await expect(amber).toHaveText("1 / 92 suspicious");
  const color = (node: Locator) =>
    node.evaluate((el) => getComputedStyle(el).color);
  expect(await color(red)).not.toBe(await color(amber));
  const menu = scope.locator("details.vendorList");
  await expect(menu).toHaveJSProperty("open", false);
  await expect(menu.getByText("Red Engine")).toBeHidden();
  await menu.locator("summary").click();
  await expect(
    menu
      .locator("div")
      .filter({ hasText: "Malicious" })
      .getByText("Red Engine"),
  ).toBeVisible();
  await expect(
    menu
      .locator("div")
      .filter({ hasText: "Suspicious" })
      .getByText("Amber Engine"),
  ).toBeVisible();
  await menu.locator("summary").click();
  await expect(menu).toHaveJSProperty("open", false);
}

for (const scenario of scenarios)
  test("URL scope · " + scenario.name, async ({ page, baseURL }) => {
    await page.setViewportSize({ width: 375, height: 812 });
    const flagged =
      scenario.value === redirect ? scenario.targets[2] : scenario.value;
    const { reports, requests } = await openTool(page, baseURL!, flagged);
    await analyze(page, scenario.value);
    const results = page.locator(".urlResults");
    await expect(results.locator(".engineScores")).toHaveCount(
      scenario.targets.length,
    );
    await expect(results).toContainText(new RegExp(scenario.label, "i"));
    expect(reports.map((x) => x.value).sort()).toEqual(
      [...scenario.targets].sort(),
    );
    for (const record of reports)
      expect(record).toEqual({
        type: /^https?:\/\//.test(record.value) ? "URL" : "Domain",
        value: record.value,
        vt: true,
        abuse: false,
      });
    await expect(results).not.toContainText("0 / 92 suspicious");
    if (scenario.targets.includes(flagged)) {
      const hit = results
        .locator(".vtRow")
        .filter({ hasText: "1 / 92 malicious" });
      await vendors(hit);
      if (scenario.value === redirect)
        await expect(page.locator(".intelVerdict h3")).toHaveText(
          /Malicious|Suspicious/,
        );
    } else await expect(results.locator(".vendorList")).toHaveCount(0);
    if (scenario.value === reset)
      await expect(page.locator(".intelVerdict")).toContainText(
        /Phishing\.Database/,
      );
    const profile = page.locator(".intelProfile");
    for (const text of [
      "Registrant " + new URL(scenario.value).hostname,
      "Fixture Network",
      "Fixture CA",
      "2026-01-10",
      "8.8.8.8",
      "2001:4860:4860::8888",
      "1.1.1.1",
    ])
      await expect(
        profile.getByText(text, { exact: false }).first(),
      ).toBeVisible();
    const privateData = new RegExp(
      "DummyRecipient|DummyResetMarker|DummyNestedMarker|DummyWorker|qasecret|a8F92kLm7xQp39|" +
        account,
      "i",
    );
    expect(requests.join("\n")).not.toMatch(privateData);
    expect(requests.some((s) => s.includes("/network/phishing.idx"))).toBe(
      true,
    );
    expect(requests.some((s) => s.includes("/network/url.idx"))).toBe(true);
    expect(await page.locator(".intelSummary").innerText()).not.toMatch(
      privateData,
    );
    expect(
      await page
        .locator("a")
        .evaluateAll((links) =>
          links.map((link) => link.getAttribute("href")).join(" "),
        ),
    ).not.toMatch(privateData);
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth),
    ).toBeLessThanOrEqual(375);
  });

test("Flagged vendor details for file, IP, domain and email with zero-count suppression", async ({
  page,
  baseURL,
}) => {
  const cases = [
    "abcd".repeat(16),
    "8.8.8.8",
    "example.org",
    "person@example.org",
  ];
  for (const input of cases) {
    const target = input.split("@").pop()!;
    await page.unrouteAll({ behavior: "wait" });
    await openTool(page, baseURL!, target);
    await analyze(page, input);
    const result = page.locator(".intelSummary .intelVirus");
    await vendors(result);
    const clean = input
      .replace("8.8.8.8", "1.1.1.1")
      .replace("abcd", "eeee")
      .replace("example.org", "example.net");
    await analyze(page, clean);
    await expect(result).toContainText("0 / 92 malicious");
    await expect(result).not.toContainText("0 / 92 suspicious");
    await expect(result.locator(".vendorList,.vtWarning,.vtBad")).toHaveCount(
      0,
    );
  }
});
