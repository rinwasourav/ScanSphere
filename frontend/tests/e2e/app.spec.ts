import { expect, test } from "@playwright/test";

const E2E_EMAIL = process.env.E2E_EMAIL || "";
const E2E_PASSWORD = process.env.E2E_PASSWORD || "";

test.describe("ScanSphere public & auth boundary", () => {
  test("redirects unauthenticated users from protected dashboard to login", async ({ page }) => {
    await page.goto("/dashboard");
    await expect(page).toHaveURL(/\/login/);
    await expect(page.getByRole("heading", { name: /sign in/i })).toBeVisible();
  });

  test("renders accessible login, register, verify-email, and forgot-password pages", async ({
    page,
  }) => {
    await page.goto("/login");
    await expect(page.getByLabel(/email/i)).toBeVisible();
    await expect(page.getByLabel(/password/i)).toBeVisible();

    await page.getByRole("link", { name: /forgot password/i }).click();
    await expect(page).toHaveURL(/\/forgot-password/);
    await expect(page.getByText(/not yet enabled in the backend API/i)).toBeVisible();

    await page.goto("/register");
    await expect(page.getByLabel(/full name/i)).toBeVisible();
    await expect(page.getByLabel(/organization name/i)).toBeVisible();

    await page.goto("/verify-email");
    await expect(page.getByRole("heading", { name: /verify/i })).toBeVisible();
  });

  test("remains responsive without horizontal overflow on mobile", async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto("/login");
    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth > window.innerWidth + 1,
    );
    expect(overflow).toBe(false);
  });
});

test.describe("ScanSphere authenticated live workflows", () => {
  test.skip(!E2E_EMAIL || !E2E_PASSWORD, "Set E2E_EMAIL and E2E_PASSWORD for live backend E2E.");

  test("signs in with HttpOnly cookies and keeps localStorage free of tokens", async ({ page }) => {
    await page.goto("/login");
    await page.getByLabel(/email/i).fill(E2E_EMAIL);
    await page.getByLabel(/password/i).fill(E2E_PASSWORD);
    await page.getByRole("button", { name: /^sign in$/i }).click();

    await expect(page).toHaveURL(/\/dashboard/);
    await expect(page.getByRole("heading", { name: "Security Overview" })).toBeVisible();

    const storedKeys = await page.evaluate(() => ({
      local: Object.keys(window.localStorage),
      session: Object.keys(window.sessionStorage),
    }));
    const suspicious = [...storedKeys.local, ...storedKeys.session].filter((k) =>
      /token|jwt|auth|password|refresh/i.test(k),
    );
    expect(suspicious).toEqual([]);
  });

  test("navigates core sections, enforces target readiness, and shows honest MFA status", async ({
    page,
  }) => {
    await page.goto("/login");
    await page.getByLabel(/email/i).fill(E2E_EMAIL);
    await page.getByLabel(/password/i).fill(E2E_PASSWORD);
    await page.getByRole("button", { name: /^sign in$/i }).click();
    await expect(page).toHaveURL(/\/dashboard/);

    // Organizations
    await page.goto("/organizations");
    await expect(page.getByRole("heading", { name: "Organizations & Team" })).toBeVisible();

    // Projects -> create project
    const projectName = `E2E Project ${Date.now()}`;
    await page.goto("/projects");
    await page.getByRole("button", { name: /new project/i }).click();
    await page.getByLabel(/project name/i).fill(projectName);
    await page.getByRole("button", { name: /create project/i }).click();
    await expect(page.getByRole("link", { name: projectName })).toBeVisible();

    // Targets -> add target and verify separation of ownership & written authorization
    await page.goto("/targets");
    await page.getByRole("button", { name: /add target/i }).click();
    await page.getByLabel(/target name/i).fill("E2E Target");
    await page.getByLabel(/base url/i).fill("https://e2e.example.com");
    await page.getByRole("dialog").getByRole("button", { name: /add target/i }).click();
    await expect(page.getByRole("link", { name: "E2E Target" })).toBeVisible();

    await page.getByRole("link", { name: "E2E Target" }).click();
    await expect(page.getByText(/Step 1: Domain Ownership Verification/i)).toBeVisible();
    await expect(page.getByText(/Step 2: Written Testing Authorization/i)).toBeVisible();
    await expect(page.getByText(/Scanning blocked until both requirements are met/i)).toBeVisible();

    // Findings filters
    await page.goto("/findings");
    await expect(page.getByRole("heading", { name: "Findings" })).toBeVisible();
    await expect(page.getByLabel("Filter by severity")).toBeVisible();
    await expect(page.getByLabel("Filter by confidence")).toBeVisible();

    // Settings honest MFA notice
    await page.goto("/settings");
    await expect(page.getByText(/Planned — backend endpoints not yet available/i)).toBeVisible();
  });
});
