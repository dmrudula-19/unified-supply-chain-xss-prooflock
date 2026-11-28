const { test, expect } = require("@playwright/test");

function localDateKey(date) {
  return [
    date.getFullYear(),
    String(date.getMonth() + 1).padStart(2, "0"),
    String(date.getDate()).padStart(2, "0")
  ].join("-");
}

function timestampForDayOffset(offset) {
  const date = new Date();
  date.setDate(date.getDate() + offset);
  date.setHours(12, 0, 0, 0);
  return date.toISOString();
}

test("shows today's artifacts by default and lets users browse another date", async ({ page }) => {
  const today = localDateKey(new Date());
  const yesterdayDate = new Date();
  yesterdayDate.setDate(yesterdayDate.getDate() - 1);
  const yesterday = localDateKey(yesterdayDate);
  const dashboard = {
    updatedAt: new Date().toISOString(),
    workflow: { name: "Test workflow", file: ".github/workflows/test.yml", steps: [] },
    telemetry: null,
    ast: { targets: [], latest: null },
    tests: { running: false, latest: null },
    artifacts: [
      {
        id: "artifacts/today.json",
        name: "today.json",
        directory: "artifacts",
        modifiedAt: timestampForDayOffset(0),
        size: 128,
        url: "/api/artifacts/artifacts/today.json"
      },
      {
        id: "telemetry_artifacts/today.png",
        name: "today.png",
        directory: "telemetry_artifacts",
        modifiedAt: timestampForDayOffset(0),
        size: 2048,
        url: "/api/artifacts/telemetry_artifacts/today.png"
      },
      {
        id: "artifacts/yesterday.json",
        name: "yesterday.json",
        directory: "artifacts",
        modifiedAt: timestampForDayOffset(-1),
        size: 256,
        url: "/api/artifacts/artifacts/yesterday.json"
      }
    ]
  };
  const baseUrl = process.env.PROOFLOCK_BASE_URL || "http://127.0.0.1:3000";

  await page.route("**/api/dashboard", (route) =>
    route.fulfill({ contentType: "application/json", body: JSON.stringify(dashboard) })
  );
  await page.goto(baseUrl);

  await expect(page.locator("#artifact-date")).toHaveValue(today);
  await expect(page.locator("#artifact-list tbody tr")).toHaveCount(2);
  await expect(page.locator("#artifact-list")).not.toContainText("yesterday.json");
  await expect(page.locator("#artifact-count")).toContainText("2 of 3 files");

  await page.locator("#artifact-date").fill(yesterday);
  await expect(page.locator("#artifact-list tbody tr")).toHaveCount(1);
  await expect(page.locator("#artifact-list")).toContainText("yesterday.json");
  await expect(page.locator("#artifact-count")).toContainText("1 of 3 files");

  await page.getByRole("button", { name: "Today" }).click();
  await expect(page.locator("#artifact-date")).toHaveValue(today);
  await expect(page.locator("#artifact-list tbody tr")).toHaveCount(2);
});
