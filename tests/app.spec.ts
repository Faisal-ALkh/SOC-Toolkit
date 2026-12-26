import { baseURL } from "./target";
import { test, expect } from "@playwright/test";
test("dashboard, keyboard navigation, query generation, downloads and clipboard fallback", async ({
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
  await page.screenshot({ path: "test-results/dashboard.png" });
  await page.keyboard.press("Tab");
  await expect(page.getByText("Skip to content")).toBeFocused();
  await page.keyboard.press("Alt+1");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(
    "IOC Sweep Generator",
  );
  await page.reload();
  const btn = (name: string) => page.getByRole("button", { name, exact: true });
  await page
    .getByLabel("Indicators", { exact: true })
    .fill("192.0.2.10 example.org\n10.0.0.1\nexample.org");
  await btn("Extract IOCs").click();
  await page.getByLabel("Exclude private IPs").check();
  await expect(page.getByText("2 selected")).toBeVisible();
  await page.getByLabel("Include Results Table").check();
  await page.getByLabel("Batches", { exact: true }).fill("2");
  await btn("Generate queries").click();
  await expect(page.getByText("Elastic KQL", { exact: true })).toBeVisible();
  await expect(page.locator("article")).toHaveCount(4);
  await expect(page.locator("article").first()).toContainText("| table");
  await expect(page.locator("article").last()).not.toContainText("| table");
  await btn("Copy").first().click();
  await expect(btn("Copied")).toBeVisible();
  const wait = page.waitForEvent("download");
  await btn("Download All").first().click();
  expect((await wait).suggestedFilename()).toBe("Splunk.txt");
  await btn("Regenerate").click();
  await expect(btn("Copy")).toHaveCount(4);
  await page.getByLabel("SIEM", { exact: true }).selectOption("Elastic");
  await expect(page.getByLabel("Include Results Table")).toBeHidden();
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
  await page.locator(".tool").last().click();
  const box = page.getByLabel("Original", { exact: true });
  await box.fill("bad!!");
  await page.getByRole("button", { name: "Decode", exact: true }).click();
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(box).toHaveValue("bad!!");
  await box.fill("ZXhhbXBsZS5vcmc=");
  await page.getByRole("button", { name: "Decode", exact: true }).click();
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
test("quoted file, custom Riyadh time, keyboard table order and batch conflict", async ({
  page,
}) => {
  await page.goto("./#sweep");
  await page.locator("input[type=file]:visible").setInputFiles({
    name: "synthetic.csv",
    mimeType: "text/csv",
    buffer: Buffer.from('"192.0.2.10","example.org"'),
  });
  const button = (name: string) =>
    page.getByRole("button", { name, exact: true });
  await button("Extract IOCs").click();
  await expect(page.getByText("2 selected")).toBeVisible();
  await page.getByLabel("Add time range").check();
  await page.getByLabel("Time range", { exact: true }).selectOption("Custom");
  await page.getByLabel("Start", { exact: true }).fill("2026-12-15T00:00");
  await page.getByLabel("End", { exact: true }).fill("2026-12-18T00:00");
  await page.getByLabel("Include Results Table").check();
  await button("Move src_ip right").press("Enter");
  await button("Generate queries").click();
  await expect(page.locator("article").first()).toContainText(
    "earliest=1797282000 latest=1797541200",
  );
  await expect(page.locator("article").first()).toContainText(
    "| table _time dest_ip src_ip",
  );
  await expect(page.locator("article").last()).toContainText(
    "2026-12-14T21:00:00Z",
  );
  await page.getByLabel("Max IOCs per query (optional)").fill("0");
  await button("Generate queries").click();
  await expect(page.getByRole("alert")).toContainText("positive integer");
  await expect(page.locator("article")).toHaveCount(0);
});
test("ten thousand candidates in worker with all ten batches and a common time range", async ({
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
  await expect(page.getByText(/Extraction uses all input/)).toBeVisible();
  await page.getByRole("button", { name: "Extract IOCs" }).click();
  await expect(page.getByText("10000 selected")).toBeVisible();
  await page.getByLabel("Add time range").check();
  await page.getByLabel("Batches", { exact: true }).fill("10");
  await page.getByRole("button", { name: "Generate queries" }).click();
  await expect(page.locator("article")).toHaveCount(20, { timeout: 15000 });
  const queries = await page.locator("article pre.expanded").allTextContents();
  for (const group of [queries.slice(0, 10), queries.slice(10)]) {
    expect(new Set(group.map((x) => x.split("\n")[0])).size).toBe(1);
    expect(group.join(" ").match(/host\d+\.example\.org/g)).toHaveLength(10000);
  }
  await page.getByRole("button", { name: "Reset", exact: true }).click();
  await page.locator("input[type=file]:visible").setInputFiles({
    name: "large.txt",
    mimeType: "text/plain",
    buffer: Buffer.from(data),
  });
  await page.getByRole("button", { name: "Extract IOCs" }).click();
  await expect(page.getByText("10000 selected")).toBeVisible();
});
test("time is opt-in for both platforms, even with a saved preferred preset", async ({
  page,
}) => {
  await page.addInitScript(() =>
    localStorage.setItem("soc.preferences", JSON.stringify({ range: "6h" })),
  );
  await page.goto("./#sweep");
  const timed = page.getByLabel("Add time range", { exact: true });
  const preset = page.getByLabel("Time range", { exact: true });
  const generate = page.getByRole("button", {
    name: "Generate queries",
    exact: true,
  });
  const output = page.locator("article pre.expanded");
  const verifyUntimed = async () => {
    await expect(timed).not.toBeChecked();
    await expect(preset).toHaveCount(0);
    await expect(page.getByLabel("Timestamp field")).toHaveCount(0);
    await generate.click();
    await expect(output).toHaveCount(2);
    for (const text of await output.allTextContents())
      expect(text).not.toMatch(/earliest=|latest=|@timestamp/);
    await expect(
      page.getByText("Set the time in Kibana Discover."),
    ).toBeVisible();
  };
  await page.getByLabel("Indicators", { exact: true }).fill("example.org");
  await page.getByRole("button", { name: "Extract IOCs" }).click();
  await expect(page.getByText("1 selected")).toBeVisible();
  await verifyUntimed();
  await timed.check();
  await expect(output).toHaveCount(0);
  await expect(preset).toHaveValue("6h");
  await generate.click();
  await expect(output.first()).toContainText(/earliest=\d+ latest=\d+/);
  await expect(output.last()).toContainText("@timestamp >=");
  await preset.selectOption("Custom");
  await page.getByLabel("Start", { exact: true }).fill("2026-11-01T01:15");
  await page.getByLabel("End", { exact: true }).fill("2026-11-01T02:15");
  await expect(page.getByLabel("Repeated start")).toHaveCount(0);
  await page
    .getByLabel("Time zone", { exact: true })
    .selectOption("America/New_York");
  await expect(page.getByLabel("Repeated start")).toBeVisible();
  await expect(generate).toBeDisabled();
  await page.getByLabel("Repeated start").selectOption("earlier");
  await expect(generate).toBeEnabled();
  await timed.uncheck();
  await verifyUntimed();
  await page.getByRole("button", { name: "Reset", exact: true }).click();
  await expect(timed).not.toBeChecked();
});
