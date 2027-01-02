import { baseURL } from "./target";
import { test, expect } from "@playwright/test";
const toolNames = [
  "IOC Intelligence",
  "CyberChef",
  "IOC Sweep Generator",
  "Masker",
];
const credit = "Made by Faisal.ALkherayef";
test("dashboard, keyboard navigation, type filters, query generation and clipboard fallback", async ({
  page,
}) => {
  const outside: string[] = [],
    errors: string[] = [];
  page.on("console", (message) => {
    if (message.type() === "error") errors.push(message.text());
  });
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("request", (r) => {
    if (!r.url().startsWith(baseURL) && !r.url().startsWith("blob:"))
      outside.push(r.url());
  });
  await page.addInitScript(() => {
    Object.defineProperty(navigator, "clipboard", { value: undefined });
    document.execCommand = (action) =>
      action === "copy" && !!window.getSelection()?.toString();
  });
  await page.goto("./");
  const icon = await page
    .locator('link[rel="icon"]')
    .evaluate((node: HTMLLinkElement) => node.href);
  expect(icon).toBe(baseURL + "soc-toolkit.svg");
  expect((await page.request.get(icon)).status()).toBe(200);
  const logo = page.locator(".brand img");
  await expect(logo).toBeVisible();
  expect(await logo.evaluate((img: HTMLImageElement) => img.src)).toBe(icon);
  await expect
    .poll(() => logo.evaluate((img: HTMLImageElement) => img.naturalWidth))
    .toBeGreaterThan(0);
  await expect(page.locator(".tool h2")).toHaveText(toolNames);
  const intel = page.locator('.tool[data-tool="intelligence"]');
  await expect(intel.locator(".tags span")).toHaveText([
    "IP",
    "Domain/URL",
    "Hash",
    "Email",
  ]);
  await expect(intel.locator("p")).toContainText("Domain/URL");
  await expect(page.locator('nav[aria-label="Tools"] a')).toHaveText([
    "Dashboard",
    ...toolNames,
  ]);
  await expect(page.locator("aside").getByText(credit)).toBeVisible();
  await page.screenshot({ path: "test-results/dashboard.png" });
  await page.keyboard.press("Tab");
  await expect(page.getByText("Skip to content")).toBeFocused();
  for (const [i, name] of toolNames.entries()) {
    await page.keyboard.press("Alt+" + (i + 1));
    await expect(page.getByRole("heading", { level: 1 })).toHaveText(name);
  }
  await page.keyboard.press("Alt+3");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(
    "IOC Sweep Generator",
  );
  await page.reload();
  const btn = (name: string) => page.getByRole("button", { name, exact: true });
  await page
    .getByLabel("Indicators", { exact: true })
    .fill("192.0.2.10 example.org\n10.0.0.1\nexample.org");
  await btn("Extract IOCs").click();
  await expect(page.getByText("3 selected")).toBeVisible();
  await btn("IPv4").click();
  await expect(page.getByText("2 selected")).toBeVisible();
  await btn("All").click();
  await page.getByLabel("Include results table").check();
  await page.getByLabel("Split into", { exact: true }).selectOption("2");
  await btn("Generate queries").click();
  await expect(page.getByText("Elastic KQL", { exact: true })).toBeVisible();
  await expect(page.locator("article")).toHaveCount(4);
  await expect(page.locator("article").first()).toContainText("| table");
  await expect(page.locator("article").last()).not.toContainText("| table");
  await btn("Copy").first().click();
  await expect(btn("Copied")).toBeVisible();
  await expect(page.locator("article pre")).toHaveCount(4);
  await expect(page.locator("article").first()).toContainText(
    'index=* ("192.0.2.10" OR "example.org")',
  );
  await expect(page.locator("article").nth(2)).toContainText(
    '("192.0.2.10" OR *example.org*)',
  );
  await expect(page.locator("article").last()).toContainText('"10.0.0.1"');
  await expect(page.locator(".sweep textarea")).toHaveCount(1);
  await expect(page.locator(".sweep input[type=file]")).toHaveCount(0);
  await expect(page.locator(".sweep")).not.toContainText(
    /Expand query|Download|Max IOCs|Preset|Custom field|Exclude private|Exclude internal|Field mappings|Timestamp field|Time zone/,
  );
  await btn("Regenerate").click();
  await expect(btn("Copy")).toHaveCount(4);
  await page.getByLabel("SIEM", { exact: true }).selectOption("Elastic");
  await expect(page.getByLabel("Include results table")).toBeHidden();
  await btn("Clear All").click();
  await expect(page.getByLabel("Indicators", { exact: true })).toHaveValue("");
  expect(
    await page.evaluate(() => [
      localStorage.length,
      sessionStorage.length,
      document.cookie,
    ]),
  ).toEqual([0, 0, ""]);
  expect(outside).toEqual([]);
  expect(errors).toEqual([]);
});
test("mobile layout, light mode, malformed input, decoder to sweep", async ({
  page,
}) => {
  await page.setViewportSize({ width: 375, height: 812 });
  const outside: string[] = [];
  page.on("request", (r) => {
    if (!r.url().startsWith(baseURL)) outside.push(r.url());
  });
  await page.goto("./");
  await page.getByLabel("Switch theme").click();
  await page.getByRole("button", { name: "Toggle sidebar" }).click();
  await expect(page.locator("aside").getByText(credit)).toBeVisible();
  await page.getByRole("link", { name: "About", exact: true }).click();
  await expect(page.locator("main").getByText(credit)).toBeVisible();
  await expect(page.locator(".aboutTools h2")).toHaveText(toolNames);
  const about = page.locator(".aboutTools");
  await expect(about.locator("[data-tool] h2 + p")).toHaveText([
    /Domain\/URL.*email headers/,
    /Decode text.*extract indicators/,
    /Splunk or Elastic.*batches/,
    /Mask sensitive details locally/,
  ]);
  for (const id of ["intelligence", "decoder", "sweep", "masker"])
    await expect(about.locator(`[data-tool="${id}"] h2 a`)).toHaveAttribute(
      "href",
      "#" + id,
    );
  await about.getByRole("link", { name: "Choose lookup sources" }).click();
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Settings");
  await page.goto("./#dashboard");
  await page.locator('.tool[href="#decoder"]').click();
  const box = page.getByLabel("Original", { exact: true });
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("CyberChef");
  await page.getByRole("button", { name: "Try Auto Decode" }).click();
  await box.fill("bad!!");
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(box).toHaveValue("bad!!");
  await box.fill("ZXhhbXBsZS5vcmc=");
  await expect(page.locator("pre:visible").first()).toContainText(
    "example.org",
  );
  await page.getByRole("button", { name: "Extract IOCs" }).click();
  await page.getByRole("button", { name: "Send to IOC Sweep" }).click();
  await expect(page.getByLabel("Indicators", { exact: true })).toHaveValue(
    "example.org",
  );
  for (const pageId of [
    "sweep",
    "settings",
    "intelligence",
    "about",
    "decoder",
    "dashboard",
  ]) {
    await page.goto("./#" + pageId);
    await page.waitForFunction(
      () =>
        document.querySelector("nav a[aria-current]")?.getAttribute("href") ===
        location.hash,
    );
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth),
    ).toBeLessThanOrEqual(375);
  }
  expect(outside).toEqual([]);
});
test.describe("Local date selection", () => {
  test.use({ timezoneId: "Asia/Riyadh" });
  test("Specific dates or until now, optional table, refresh after edits", async ({
    page,
  }) => {
    await page.goto("./#sweep");
    const button = (name: string) =>
      page.getByRole("button", { name, exact: true });
    const input = (name: string) => page.getByLabel(name, { exact: true });
    await input("Indicators").fill('"192.0.2.10","example.org"');
    await button("Extract IOCs").click();
    await expect(page.getByText("2 selected")).toBeVisible();
    await input("Add time range").check();
    await expect(button("Generate queries")).toBeDisabled();
    await expect(input("Until now")).toBeChecked();
    await input("Start").fill("2026-12-15T00:00");
    await input("Until now").uncheck();
    await input("End").fill("2026-12-14T00:00");
    await expect(button("Generate queries")).toBeDisabled();
    await input("End").fill("2026-12-18T00:00");
    await input("Include results table").check();
    await input("Source IP").uncheck();
    await button("Generate queries").click();
    const output = page.locator("article pre");
    await expect(output.first()).toContainText(
      "index=* earliest=12/15/2026:00:00:00 latest=12/18/2026:00:00:00",
    );
    await expect(output.first()).toContainText(
      "| table _time dest_ip action host",
    );
    await expect(output.last()).toContainText("2026-12-14T21:00:00Z");
    await input("Start").fill("2020-12-15T00:00");
    await input("Until now").check();
    await expect(input("End")).toHaveCount(0);
    await expect(output).toHaveCount(0);
    await button("Generate queries").click();
    await expect(output.first()).toContainText(
      "earliest=12/15/2020:00:00:00 latest=now",
    );
    await expect(output.last()).toContainText('@timestamp < "now"');
    await input("Indicators").fill("fc00::1 host.internal example.org");
    await expect(output).toHaveCount(0);
    await button("Extract IOCs").click();
    await button("IPv6").click();
    await button("Generate queries").click();
    await expect(output.first()).toContainText('"fc00::1"');
    await expect(output.last()).not.toContainText("example.org");
    await button("Domain/URL").click();
    await button("Generate queries").click();
    await expect(output.last()).toContainText(
      "*host.internal* OR *example.org*",
    );
  });
});
test("Ten thousand indicators are complete in ten batches and one untruncated batch", async ({
  page,
}) => {
  await page.goto("./#sweep");
  const data = Array.from(
    { length: 10000 },
    (_, i) => "host" + i + ".example.org",
  ).join("\n");
  await page.getByLabel("Indicators", { exact: true }).evaluate((el, s) => {
    const clipboardData = new DataTransfer();
    clipboardData.setData("text/plain", s);
    el.dispatchEvent(
      new ClipboardEvent("paste", {
        bubbles: true,
        cancelable: true,
        clipboardData,
      }),
    );
  }, data);
  await page.getByRole("button", { name: "Extract IOCs" }).click();
  await expect(page.getByText("10000 selected")).toBeVisible();
  await page.getByLabel("Add time range").check();
  await page.getByLabel("Time range", { exact: true }).selectOption("1h");
  const count = page.getByLabel("Split into", { exact: true });
  const generate = page.getByRole("button", { name: "Generate queries" });
  await count.selectOption("10");
  await generate.click();
  const output = page.locator("article pre");
  await expect(output).toHaveCount(20, { timeout: 15000 });
  const queries = await output.allTextContents();
  for (const group of [queries.slice(0, 10), queries.slice(10)]) {
    expect(new Set(group.map((x) => x.split("\n")[0])).size).toBe(1);
    expect(group.join(" ").match(/host\d+\.example\.org/g)).toHaveLength(10000);
  }
  await count.selectOption("1");
  await generate.click();
  await expect(output).toHaveCount(2);
  for (const q of await output.allTextContents())
    expect(q.match(/host\d+\.example\.org/g)).toHaveLength(10000);
});
test("Opt-in time, session-only settings, legacy defaults ignored", async ({
  page,
}) => {
  await page.addInitScript(() =>
    localStorage.setItem(
      "soc.preferences",
      JSON.stringify({ range: "6h", siem: "Splunk", count: 2 }),
    ),
  );
  await page.goto("./#settings");
  await expect(page.locator("main > section")).not.toHaveCount(0);
  await expect(page.locator("main > section").first()).toContainText(
    "Local checks",
  );
  await expect(
    page
      .locator("main > section")
      .getByText(
        /Preferences|Mappings|Timestamp field|Time zone|Splunk index|Max IOCs/i,
      ),
  ).toHaveCount(0);
  await page.getByLabel("Registry RDAP", { exact: true }).uncheck();
  await page.goto("./#sweep");
  const timed = page.getByLabel("Add time range", { exact: true });
  const range = page.getByLabel("Time range", { exact: true });
  const generate = page.getByRole("button", {
    name: "Generate queries",
    exact: true,
  });
  const output = page.locator("article pre");
  await page.getByLabel("Indicators", { exact: true }).fill("example.org");
  await page.getByRole("button", { name: "Extract IOCs" }).click();
  const verifyUntimed = async () => {
    await expect(timed).not.toBeChecked();
    await expect(range).toHaveCount(0);
    await generate.click();
    await expect(output).toHaveCount(2);
    expect(await output.allTextContents()).toEqual([
      'index=* ("example.org")',
      "(*example.org*)",
    ]);
  };
  await verifyUntimed();
  await timed.check();
  await expect(output).toHaveCount(0);
  await range.selectOption("1h");
  await generate.click();
  await expect(output.first()).toContainText("earliest=-1h latest=now");
  await expect(output.last()).toContainText('@timestamp >= "now-1h"');
  await page
    .getByLabel("Indicators", { exact: true })
    .fill("example.org example.net");
  await page.getByRole("button", { name: "Extract IOCs" }).click();
  await page.getByLabel("Split into").selectOption("2");
  await generate.click();
  await expect(output).toHaveCount(4);
  const [a, b, c, d] = (await output.allTextContents()).map(
    (t) => t.split("\n")[0],
  );
  expect(a).toBe(b);
  expect(c).toBe(d);
  const [, start, end] = c.match(
    /^@timestamp >= "([^"]+)" AND @timestamp < "([^"]+)"$/,
  )!;
  expect(Date.parse(end) - Date.parse(start)).toBe(3600000);
  const [from, to] = await page.evaluate(
    (dates) =>
      dates.map((s) => {
        const date = new Date(s);
        const pad = (n: number) => String(n).padStart(2, "0");
        return (
          [
            pad(date.getMonth() + 1),
            pad(date.getDate()),
            date.getFullYear(),
          ].join("/") +
          ":" +
          [date.getHours(), date.getMinutes(), date.getSeconds()]
            .map(pad)
            .join(":")
        );
      }),
    [start, end],
  );
  expect(a).toBe("index=* earliest=" + from + " latest=" + to);
  await page.getByLabel("Indicators", { exact: true }).fill("example.org");
  await page.getByRole("button", { name: "Extract IOCs" }).click();
  await timed.uncheck();
  await verifyUntimed();
  await page.getByRole("button", { name: "Clear All", exact: true }).click();
  await page.goto("./#settings");
  await expect(
    page.getByLabel("Registry RDAP", { exact: true }),
  ).not.toBeChecked();
  await page.reload();
  await expect(page.getByLabel("Registry RDAP", { exact: true })).toBeChecked();
});

test("Each Splunk copy is scoped once, including Copy All and table batches", async ({
  page,
}) => {
  await page.addInitScript(() => {
    Object.defineProperty(navigator, "clipboard", {
      value: {
        writeText: async (s: string) => {
          document.documentElement.dataset.copied = s;
        },
      },
    });
  });
  await page.goto("./#sweep");
  const field = (name: string) => page.getByLabel(name, { exact: true });
  const button = (name: string) =>
    page.getByRole("button", { name, exact: true });
  await field("SIEM").selectOption("Splunk");
  await expect(field("Splunk index")).toHaveValue("index=*");
  await field("Splunk index").fill("index=web_*");
  await field("Indicators").fill(
    "10.1.2.3 example.org 2001:db8::1 8ed4b4ed952526d89899e723f3488de4",
  );
  await button("Extract IOCs").click();
  await field("Split into").selectOption("2");
  await field("Include results table").check();
  await button("Generate queries").click();
  const queries = [
    'index=web_* ("10.1.2.3" OR "example.org")',
    'index=web_* ("2001:db8::1" OR "8ed4b4ed952526d89899e723f3488de4")',
  ].map((q) => q + "\n| table _time src_ip dest_ip action host");
  await expect(page.locator("article pre")).toHaveText(queries);
  await button("Copy All").click();
  await expect(page.locator("html")).toHaveAttribute(
    "data-copied",
    queries.join("\n\n\n"),
  );
  await button("Copy").nth(1).click();
  await expect(page.locator("html")).toHaveAttribute("data-copied", queries[1]);
  await field("Splunk index").fill("main | head 1");
  await expect(page.locator("article pre")).toHaveCount(0);
  await expect(button("Generate queries")).toBeDisabled();
  await expect(page.getByRole("alert")).toContainText("Enter one Splunk index");
  await field("SIEM").selectOption("Elastic");
  await expect(field("Splunk index")).toHaveCount(0);
  await button("Generate queries").click();
  await expect(page.locator("article pre")).toHaveCount(2);
  await expect(page.locator("article pre").first()).not.toContainText("index=");
  await field("SIEM").selectOption("Both");
  await field("Splunk index").fill("main");
  await button("Generate queries").click();
  await expect(page.locator("article pre").first()).toContainText(
    "index=main (",
  );
  await expect(page.locator("article pre").last()).not.toContainText("index=");
  await button("Reset").click();
  await expect(field("Splunk index")).toHaveValue("index=*");
});
test("Domain/URL selects both formats and preserves their SIEM syntax", async ({
  page,
}) => {
  await page.goto("./#sweep");
  const button = (name: string) =>
    page.getByRole("button", { name, exact: true });
  const input = page.getByLabel("Indicators", { exact: true });
  await expect(input).toHaveAttribute("placeholder", /Domain\/URL/);
  await input.fill(
    "example.org\nhttps://example.net/path\n192.0.2.10\nexample.org",
  );
  await button("Extract IOCs").click();
  await expect(button("Domain/URL").locator("span")).toHaveText("2");
  await expect(button("Domain")).toHaveCount(0);
  await expect(button("URL")).toHaveCount(0);
  await button("Domain/URL").click();
  await expect(page.getByText("2 selected")).toBeVisible();
  await page.locator(".sweep-review > summary").click();
  await page.getByText(/Additional hosts from URLs/).click();
  await expect(page.locator(".sweep-review pre:visible")).toContainText(
    "example.net",
  );
  await button("Generate queries").click();
  await expect(page.locator("article pre")).toHaveText([
    'index=* ("example.org" OR "https://example.net/path")',
    '(*example.org* OR "https://example.net/path")',
  ]);
  await button("All").click();
  await expect(page.getByText("3 selected")).toBeVisible();
});
test("Sweep normalizes derived hosts and isolates SIEM errors without partial batches", async ({
  page,
}) => {
  await page.goto("./#sweep");
  const button = (name: string) =>
    page.getByRole("button", { name, exact: true });
  await page
    .getByLabel("Indicators", { exact: true })
    .fill(
      "https://example.org./a https://example.org/$test https://example.net/b",
    );
  await button("Extract IOCs").click();
  await page.locator(".sweep-review > summary").click();
  await page
    .getByLabel("Select https://example.net/b", { exact: true })
    .uncheck();
  await page.getByText(/Additional hosts from URLs/).click();
  await button("Include hosts").click();
  await expect(page.getByText(/Additional hosts from URLs/)).toHaveCount(0);
  await expect(page.getByText("3 selected")).toBeVisible();
  await page.getByLabel("Split into", { exact: true }).selectOption("2");
  await button("Generate queries").click();
  await expect(page.getByRole("alert")).toContainText(
    "Splunk query unavailable",
  );
  await expect(page.locator("article pre")).toHaveCount(2);
  await expect(page.locator("article pre").first()).toContainText(
    "https://example.org/$test",
  );
  await expect(page.locator("article pre").last()).toHaveText(
    "(*example.org*)",
  );
  await page
    .getByLabel("Select https://example.org/$test", { exact: true })
    .uncheck();
  await button("Generate queries").click();
  await expect(page.getByRole("alert")).toHaveCount(0);
  await expect(page.locator("article pre")).toHaveCount(4);
  await expect(page.locator("article pre").nth(1)).toHaveText(
    'index=* ("example.org")',
  );
});
test("CyberChef search, recipe order, pause, manual baking and reset", async ({
  page,
}) => {
  await page.goto("./#decoder");
  const btn = (name: string) => page.getByRole("button", { name, exact: true });
  const box = page.getByLabel("Original", { exact: true });
  const output = page.locator(".chefOutput>pre");
  const search = page.getByLabel("Search operations");
  await box.fill("SGk=");
  await search.fill("base64");
  await btn("From Base64").click();
  await expect(output).toContainText("Hi");
  await search.fill("");
  await btn("Uppercase").click();
  await expect(output).toContainText("HI");
  await btn("Disable Uppercase").click();
  await btn("Move Uppercase up").click();
  await expect(page.locator(".chefTitle").first()).toContainText("Uppercase");
  await expect(output).toContainText("Hi");
  await btn("Remove Uppercase").click();
  await page.getByLabel("Auto Bake").uncheck();
  await box.fill("SGVsbG8=");
  await expect(output).toHaveCount(0);
  await btn("Bake").click();
  await expect(output).toContainText("Hello");
  await page.getByLabel("View", { exact: true }).selectOption("Hex bytes");
  await box.fill("SGk=");
  await btn("Bake").click();
  await expect(output).toContainText("48 69");
  await btn("Clear All").click();
  await expect(box).toHaveValue("");
  await expect(page.locator(".chefStep")).toHaveCount(0);
});
