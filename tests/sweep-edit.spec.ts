import { expect, test } from "@playwright/test";

for (const width of [375, 1440])
  test(
    "Add/remove indexes and edit Splunk field names at " + width,
    async ({ page }) => {
      await page.setViewportSize({ width, height: 900 });
      await page.goto("./#sweep");
      const button = (name: string) =>
        page.getByRole("button", { name, exact: true });
      const input = (name: string) => page.getByLabel(name, { exact: true });
      const render = button("Generate queries");
      await input("Indicators").fill("1.1.1.1 example.org");
      await button("Extract IOCs").click();
      await expect(page.getByText("2 selected")).toBeVisible();
      await input("Split into").selectOption("2");
      await button("Add Splunk index").click();
      await expect(input("Splunk index 2")).toBeFocused();
      await expect(render).toBeDisabled();
      await input("Splunk index 2").fill("web_*");
      await expect(page.getByText(/Indexes use OR/)).toBeVisible();
      await input("Splunk index").fill("index=fw");
      await button("Add Splunk index").click();
      await input("Splunk index 3").fill("bad | head 1");
      await expect(render).toBeDisabled();
      await button("Remove Splunk index 3").click();
      await input("Include results table").check();
      await input("Source IP field name").fill("source.ip");
      await input("Username").check();
      await input("Username field name").fill("User Name");
      await page.getByText("More columns", { exact: true }).click();
      await input("Destination port").check();
      await input("Destination port field name").fill("destPort");
      await render.click();
      const queries = page.locator(".sweep article pre");
      const line =
        '\n| table _time source.ip dest_ip action host "User Name" destPort';
      await expect(queries).toHaveText([
        '(index=fw OR index=web_*) ("1.1.1.1")' + line,
        '(index=fw OR index=web_*) ("example.org")' + line,
        '("1.1.1.1")',
        "(*example.org*)",
      ]);
      expect(
        await page.evaluate(() => document.documentElement.scrollWidth),
      ).toBeLessThanOrEqual(width);
      await input("Source IP field name").fill("raw | stats count");
      await expect(queries).toHaveCount(0);
      await expect(render).toBeDisabled();
      await input("SIEM").selectOption("Elastic");
      await expect(render).toBeEnabled();
      await expect(input("Splunk index 2")).toHaveCount(0);
      await input("SIEM").selectOption("Both");
      await button("Reset field names").click();
      await expect(input("Source IP field name")).toHaveValue("src_ip");
      await button("Remove Splunk index 1").click();
      await expect(input("Splunk index")).toHaveValue("web_*");
      await render.click();
      await expect(queries.first()).toHaveText(
        'index=web_* ("1.1.1.1")\n| table _time src_ip dest_ip action host user dest_port',
      );
      await button("Clear All").click();
      await expect(input("Splunk index")).toHaveValue("index=*");
      await expect(input("Include results table")).not.toBeChecked();
    },
  );
