import { expect, test } from "@playwright/test";

test("blocks unauthorized and out-of-scope targets", async ({ page }) => {
  await page.goto("/");
  await page.fill("#domain", "http://example.com");
  await page.click('[data-testid="start-scan"]');
  await expect(page.getByText("Enter a domain name, not a URL.")).toBeVisible();

  await page.fill("#domain", "google.com");
  await page.click('[data-testid="start-scan"]');
  await expect(page.getByText("Please confirm you are authorized")).toBeVisible();

  await page.check('[data-testid="authorize"]');
  await page.click('[data-testid="start-scan"]');
  await expect(page.getByText(/not in AUTHORIZED_DOMAINS/)).toBeVisible();
  await expect(page).toHaveURL(/\/$|#\/$/);
});

test("scans the lab end to end and shows results, reports and history", async ({ page }) => {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("console", (m) => m.type() === "error" && errors.push(m.text()));

  await page.goto("/");
  await page.getByRole("button", { name: /localhost \(practice lab\)/ }).click();
  await page.check('[data-testid="authorize"]');
  await page.click('[data-testid="start-scan"]');
  await expect(page).toHaveURL(/#\/scan\//);
  await expect(page.getByTestId("results")).toBeVisible({ timeout: 60_000 });
  await expect(page.getByTestId("scan-target")).toHaveText("localhost");
  await expect(page.getByLabel("Grade F")).toBeVisible();

  const findings = page.getByTestId("findings");
  await findings.scrollIntoViewIfNeeded();
  await expect(findings.getByText("Exposed .env file").first()).toBeVisible();
  await page.getByRole("button", { name: "Critical", exact: true }).click();
  await expect(findings.locator("li")).toHaveCount(2);
  await findings.locator("li button").first().click();
  await expect(findings.getByText("Remediation")).toBeVisible();

  const html = await page.request.get(await page.getByRole("link", { name: "HTML" }).getAttribute("href") as string);
  expect(html.status()).toBe(200);
  expect(await html.text()).toContain("SurfaceWatch report");

  await page.getByRole("link", { name: "History" }).click();
  await expect(page.getByTestId("scan-card").first()).toBeVisible();
  expect(errors).toEqual([]);
});

test("unknown scan id shows a friendly error", async ({ page }) => {
  await page.goto("/#/scan/00000000-0000-0000-0000-000000000000");
  await expect(page.getByText("Scan not found")).toBeVisible();
});
