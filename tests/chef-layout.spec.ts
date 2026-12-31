import { expect, test } from "@playwright/test";

test("wide screens use the workspace and either CyberChef panel can collapse", async ({
  page,
}) => {
  await page.setViewportSize({ width: 2560, height: 1440 });
  await page.goto("./#intelligence");
  const indicator = page.getByLabel("Indicator", { exact: true });
  await expect(indicator).toBeVisible();
  expect(await indicator.evaluate((el) => el.clientWidth)).toBeGreaterThan(
    1760,
  );
  await page.goto("./#decoder");
  const button = (name: string) =>
    page.getByRole("button", { name, exact: true });
  const input = page.getByLabel("Original", { exact: true });
  const width = () => input.evaluate((el) => el.clientWidth);
  const output = page.locator(".chefOutput > pre");
  const search = page.getByLabel("Search operations");
  await search.fill("Base64");
  await button("From Base64").click();
  await input.fill("SGk=");
  await expect(output).toContainText("Hi");
  const original = await width();
  await button("Collapse Operations").press("Enter");
  await expect(button("Expand Operations")).toBeFocused();
  await expect(search).toBeHidden();
  const onePanel = await width();
  expect(onePanel).toBeGreaterThan(original);
  await page.getByLabel("Auto Bake").uncheck();
  await button("Collapse Recipe").click();
  await expect(button("Expand Recipe")).toHaveAttribute(
    "aria-expanded",
    "false",
  );
  await expect(page.locator(".chefSteps")).toBeHidden();
  expect(await width()).toBeGreaterThan(onePanel);
  await expect(output).toContainText("Hi");
  await input.fill("SGVsbG8=");
  await expect(output).toHaveCount(0);
  await button("Bake").click();
  await expect(output).toContainText("Hello");
  await button("Expand Operations").click();
  await expect(search).toHaveValue("Base64");
  expect(await width()).toBeGreaterThan(original);
  await button("Expand Recipe").click();
  await expect(page.locator(".chefSteps")).toContainText("From Base64");
  await expect(page.getByLabel("Auto Bake")).not.toBeChecked();
  await expect(output).toContainText("Hello");
  expect(await width()).toBe(original);
});

test("compact CyberChef panels stay reachable on phone and tablet screens", async ({
  page,
}) => {
  await page.setViewportSize({ width: 375, height: 820 });
  await page.goto("./#decoder");
  await page.getByTitle("Switch theme").click();
  for (const width of [320, 375, 768]) {
    await page.setViewportSize({ width, height: 820 });
    const top = () =>
      page
        .locator(".chefEditors")
        .evaluate((el) => el.getBoundingClientRect().top + window.scrollY);
    const before = await top();
    for (const name of [
      "Collapse Recipe",
      "Collapse Operations",
      "Expand Recipe",
      "Expand Operations",
    ]) {
      await page.getByRole("button", { name, exact: true }).click();
      expect(
        await page.evaluate(() => document.documentElement.scrollWidth),
      ).toBeLessThanOrEqual(width);
      if (name === "Collapse Operations")
        expect(await top()).toBeLessThan(before);
    }
    await expect(page.getByLabel("Search operations")).toBeVisible();
    await expect(
      page.getByRole("button", { name: "Try Auto Decode" }),
    ).toBeVisible();
  }
});
