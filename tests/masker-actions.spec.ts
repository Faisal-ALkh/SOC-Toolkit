import { test, expect, type Page } from "@playwright/test";
async function start(page: Page, text: string) {
  await page.goto("./#masker");
  const source = page.getByLabel("Original Text", { exact: true }),
    result = page.getByLabel("Sanitized Text", { exact: true });
  const button = (name: string) =>
    page.getByRole("button", { name, exact: true });
  await source.fill(text);
  await expect(result).not.toHaveValue("");
  await page
    .locator(".mxPanel summary")
    .filter({ hasText: "Mapping & Relationships" })
    .click();
  return { source, result, button };
}
test("Manual selection and per-occurrence decisions are reversible and cannot expose a credential", async ({
  page,
}) => {
  const input = "review violet / user=ann user=ann password=justADemo";
  const { source, result, button } = await start(page, input);
  await source.press("Home");
  for (let i = 0; i < 7; i++) await source.press("ArrowRight");
  for (let i = 0; i < 6; i++) await source.press("Shift+ArrowRight");
  await expect(button("Mask selection")).toBeEnabled();
  await button("Mask selection").click();
  await page
    .getByRole("dialog")
    .getByLabel(/Custom replacement/)
    .fill("PROJECT");
  await button("Apply").click();
  await expect(result).toHaveValue(
    "review PROJECT / user=USER_001 user=USER_001 password=[REDACTED_PASSWORD]",
  );
  await button("ann").click();
  await button("Next occurrence").click();
  await button("Keep this occurrence").click();
  await expect(result).toHaveValue(
    "review PROJECT / user=USER_001 user=ann password=[REDACTED_PASSWORD]",
  );
  await expect(page.locator(".mxRetained")).toBeVisible();
  await button("Mask this occurrence").click();
  await expect(result).toHaveValue(/user=USER_001 user=USER_001/);
  await source.press("Control+a");
  await button("Mask selection").click();
  await button("Apply").click();
  await expect(page.getByRole("alert")).toContainText("Credentials cannot");
  await button("Cancel").click();
  await expect(source).toHaveValue(input);
});
test("Merge only on confirmation, restore separate identities and confirm host role", async ({
  page,
}) => {
  const { result, button } = await start(page, "HQ-DC01 HQ-DC02");
  await page.getByLabel("Select HOST_001").check();
  await page.getByLabel("Select HOST_002").check();
  await button("Merge identities").click();
  await expect(result).toHaveValue("HOST_001 HOST_001");
  await button("HQ-DC02").click();
  await button("Separate identities").click();
  await expect(result).toHaveValue("HOST_001 HOST_002");
  await page
    .getByRole("row")
    .filter({ hasText: "HQ-DC02" })
    .getByRole("button", { name: "Confirm DC" })
    .click();
  await expect(result).toHaveValue("HOST_001 DC_001");
  await button("Preview").click();
  await expect(page.getByRole("dialog")).toContainText(
    "DC_001 = Domain Controller",
  );
});
test("A corrected network assignment updates every occurrence and the copy preview", async ({
  page,
}) => {
  const { result, button } = await start(page, "10.1.1.1:80 10.1.1.1:443");
  await button("Edit").click();
  await page.getByLabel("Ownership").selectOption("CLIENT_001");
  await page
    .getByLabel("Network relationship", { exact: true })
    .selectOption("INTERNAL");
  await page.getByLabel("Confirmed network", { exact: true }).fill("NET47");
  await button("Apply").click();
  const name = "CLIENT_001_INTERNAL_PRIVATE_IPV4_NET47_IP001";
  await expect(result).toHaveValue(name + ":80 " + name + ":443");
  await button("Preview").click();
  await expect(page.getByRole("dialog")).toContainText("NET47 = " + name);
  await expect(page.getByRole("dialog")).not.toContainText("10.1.1.1");
});
