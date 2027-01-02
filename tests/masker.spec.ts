import { expect, test, type Page } from "@playwright/test";

function controls(page: Page) {
  const field = (name: string) => page.getByLabel(name, { exact: true });
  return {
    field,
    button: (name: string) => page.getByRole("button", { name, exact: true }),
    source: field("Original Text"),
    result: field("Sanitized Text"),
  };
}

test("Masker keeps pasted content and restoration in memory without network or automatic copying", async ({
  page,
  context,
}) => {
  const writes: string[] = [];
  await page.exposeFunction("captureCopy", (value: string) =>
    writes.push(value),
  );
  await page.addInitScript(() => {
    Object.defineProperty(navigator, "clipboard", {
      value: {
        writeText: (value: string) =>
          (
            window as Window & {
              captureCopy?: (value: string) => Promise<void>;
            }
          ).captureCopy!(value),
      },
    });
  });
  await page.goto("./");
  await expect(page.locator('.tool[href="#masker"]')).toBeVisible();
  await page.keyboard.press("Alt+4");
  await expect(page).toHaveURL(/#masker$/);
  const { source, result, field, button } = controls(page);
  await expect(
    page
      .locator(".mxPanel summary")
      .filter({ hasText: "Mapping & Relationships" }),
  ).toBeVisible();
  await page.evaluate(() => document.fonts.ready.then(() => undefined));
  const traffic: string[] = [];
  context.on("request", (r) => {
    if (r.resourceType() !== "font") traffic.push(r.url());
  });
  const input =
    'user=Alice password="DemoSecret!"\n<img src="https://invalid.test/image" onerror="alert(1)">';
  await source.fill(input);
  await button("Mask").click();
  await expect(result).toHaveValue(/user=USER_001.*REDACTED_PASSWORD/);
  await expect(source).toHaveValue(input);
  await expect(page.locator(".mx img")).toHaveCount(0);
  await page
    .locator(".mx summary")
    .filter({ hasText: "Restore Response" })
    .click();
  await field("AI response").fill("USER_001, USER_999, [REDACTED_PASSWORD]");
  await expect(
    page.getByRole("textbox", { name: "Restored response" }),
  ).toHaveValue("Alice, USER_999, [REDACTED_PASSWORD]");
  await expect(page.getByText(/Unknown identifiers.*USER_999/)).toBeVisible();
  expect(writes).toEqual([]);
  await button("Copy Sanitized Text").click();
  await expect.poll(() => writes.length).toBe(1);
  expect(writes[0]).toBe(await result.inputValue());
  expect(writes[0]).not.toMatch(/Alice|DemoSecret/);
  await button("Copy Restored Response").click();
  await expect.poll(() => writes.length).toBe(2);
  expect(writes[1]).toBe(
    await page.getByRole("textbox", { name: "Restored response" }).inputValue(),
  );
  expect(traffic).toEqual([]);
  expect(
    await page.evaluate(async () => [
      localStorage.length,
      sessionStorage.length,
      document.cookie,
      (await indexedDB.databases()).length,
      (await caches.keys()).length,
      location.hash,
      location.search,
    ]),
  ).toEqual([0, 0, "", 0, 0, "#masker", ""]);
  await page.keyboard.press("Alt+2");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("CyberChef");
  await page.keyboard.press("Alt+4");
  await expect(source).toHaveValue(input);
  await expect(
    page.getByRole("textbox", { name: "Restored response" }),
  ).toHaveValue(/Alice/);
  await button("New Investigation").click();
  await expect(source).toHaveValue("");
  await expect(field("AI response")).toHaveValue("");
  await expect(button("Undo")).toBeDisabled();
  await source.fill("user=Alex");
  await expect(result).toHaveValue("user=USER_001");
  await page.keyboard.press("Alt+3");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(
    "IOC Sweep Generator",
  );
  await button("Clear All").click();
  await page.keyboard.press("Alt+4");
  await expect(source).toHaveValue("");
  await source.fill("user=Alice");
  await expect(result).toHaveValue("user=USER_001");
  await page.reload();
  await expect(source).toHaveValue("");
  await expect(button("Undo")).toBeDisabled();
});

test("Masker edits stable mappings, synchronizes occurrences and reverses changes", async ({
  page,
}) => {
  await page.goto("./#masker");
  const { source, result, field, button } = controls(page);
  await source.fill("user=Alice\nuser=Alice");
  await expect(result).toHaveValue("user=USER_001\nuser=USER_001");
  await field("Search original text").fill("alice");
  await expect(page.locator(".mxMarks mark")).toHaveCount(4);
  await button("Next occurrence").click();
  await expect(page.locator(".mxSearch")).toContainText("2 / 2");
  await button("Previous occurrence").click();
  await expect(page.locator(".mxSearch")).toContainText("1 / 2");
  await page
    .locator(".mx summary")
    .filter({ hasText: "Mapping & Relationships" })
    .click();
  await button("Edit").click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel(/Custom replacement/).fill("REVIEWER");
  await dialog.getByRole("button", { name: "Apply" }).click();
  await expect(result).toHaveValue("user=REVIEWER\nuser=REVIEWER");
  await button("Undo").click();
  await expect(result).toHaveValue("user=USER_001\nuser=USER_001");
  await button("Redo").click();
  await expect(result).toHaveValue("user=REVIEWER\nuser=REVIEWER");
  await button("Clear").click();
  await expect(source).toHaveValue("");
  await source.fill("user=Bob\nuser=Alice");
  await expect(result).toHaveValue("user=USER_002\nuser=REVIEWER");
  await page.locator(".mxSummary button").filter({ hasText: "Users" }).click();
  const row = page.getByRole("row").filter({ hasText: "Alice" });
  await row.getByRole("button", { name: "Keep Original" }).click();
  await expect(result).toHaveValue("user=USER_002\nuser=Alice");
  await page
    .locator(".mxSummary button")
    .filter({ hasText: "Kept Original" })
    .click();
  await row.getByRole("button", { name: "Reapply Masking" }).click();
  await expect(result).toHaveValue("user=USER_002\nuser=REVIEWER");
});

test("Masker supports pasted aliases, exact restoration and choosing ambiguous originals", async ({
  page,
}) => {
  await page.goto("./#masker");
  const { source, result, field, button } = controls(page);
  await page
    .locator(".mx summary")
    .filter({ hasText: "Client Configuration" })
    .click();
  await field("Client names & aliases").evaluate((el) => {
    const clipboardData = new DataTransfer();
    clipboardData.setData("text/plain", "NORTH\nWEST");
    el.dispatchEvent(
      new ClipboardEvent("paste", { bubbles: true, clipboardData }),
    );
  });
  await expect(button("Remove NORTH")).toBeVisible();
  await expect(button("Remove WEST")).toBeVisible();
  await source.fill("NORTH WEST NORTH");
  await expect(result).toHaveValue("CLIENT_001 CLIENT_001 CLIENT_001");
  await page
    .locator(".mx summary")
    .filter({ hasText: "Restore Response" })
    .click();
  await field("AI response").fill("CLIENT_001 and CLIENT_001X");
  await expect(
    page.getByRole("textbox", { name: "Restored response" }),
  ).toHaveValue("CLIENT_001 and CLIENT_001X");
  await page
    .getByLabel(/Choose an original for CLIENT_001/)
    .selectOption("WEST");
  await expect(
    page.getByRole("textbox", { name: "Restored response" }),
  ).toHaveValue("WEST and CLIENT_001X");
  await button("New Investigation").click();
  await expect(page.locator(".mxTags .chip")).toHaveCount(0);
});

for (const width of [375, 1440]) {
  test(
    "Masker shows scoped NAT context, preview and responsive editors at " +
      width,
    async ({ page }) => {
      const mobile = width < 800;
      await page.setViewportSize({ width, height: 900 });
      await page.goto("./");
      const { source, result, button, field } = controls(page);
      if (mobile) {
        await button("Switch theme").click();
        await button("Toggle sidebar").click();
        await page.getByRole("link", { name: "Masker", exact: true }).click();
      } else await page.locator('.tool[href="#masker"]').click();
      await button("Load Example").click();
      await expect(result).toHaveValue(/NET01_IP\d+/);
      const left = (await source.boundingBox())!,
        right = (await result.boundingBox())!;
      if (mobile) expect(right.y).toBeGreaterThan(left.y);
      else expect(right.x).toBeGreaterThan(left.x);
      await button("Expand Sanitized Text").click();
      await expect(source).toBeHidden();
      await button("Collapse Sanitized Text").click();
      await expect(source).toBeVisible();
      await button("Preview").click();
      const preview = page.getByRole("dialog");
      await expect(preview).toContainText("INVESTIGATION CONTEXT");
      await expect(preview).toContainText("NAT001");
      await expect(preview).toContainText("NAT002");
      await expect(preview).not.toContainText(
        /10\.10\.10\.5|DEMO_ONLY|LAB-PC01|203\.0\.113\.8/,
      );
      await preview.getByRole("button", { name: "Close" }).click();
      await field("Include context").uncheck();
      await button("Preview").click();
      expect(await preview.locator("pre").textContent()).toBe(
        await result.inputValue(),
      );
      await preview.getByRole("button", { name: "Close" }).click();
      await page
        .locator(".mxSummary button")
        .filter({ hasText: "NAT" })
        .click();
      await expect(field("Mapping category")).toHaveValue("NAT");
      const table = page.locator(".mxScroll tbody");
      await expect(table.locator("tr")).toHaveCount(2);
      await expect(table.locator("tr").first()).toContainText("51521");
      await expect(table.locator("tr").last()).toContainText("40002");
      expect(
        await page.evaluate(() => document.documentElement.scrollWidth),
      ).toBeLessThanOrEqual(width);
    },
  );
}
