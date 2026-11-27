const { test, expect } = require("@playwright/test");

test.describe("ProofLock Phase 3 Sandbox Telemetry", () => {
  test("runs a clean target and records bounded execution evidence", async ({ request }) => {
    const baseUrl = process.env.PROOFLOCK_BASE_URL || "http://127.0.0.1:3000";
    const response = await request.post(`${baseUrl}/api/sandbox/run`, {
      data: { target: "src/ast-engine/clean_test.js" }
    });

    expect(response.ok()).toBeTruthy();
    const report = await response.json();
    expect(report.target).toBe("src/ast-engine/clean_test.js");
    expect(report.status).toBe("COMPLETED");
    expect(report.exitCode).toBe(0);
    expect(report.timedOut).toBe(false);
    expect(report.durationMs).toBeGreaterThanOrEqual(0);
    expect(report.securityEnforcement.processTimeoutMs).toBe(5000);
    expect(report.artifact).toMatch(/^artifacts\/Sandbox_Run_\d+\.json$/);
  });

  test("rejects targets outside the sandbox allowlist", async ({ request }) => {
    const baseUrl = process.env.PROOFLOCK_BASE_URL || "http://127.0.0.1:3000";
    const response = await request.post(`${baseUrl}/api/sandbox/run`, {
      data: { target: "src/frontend/server.js" }
    });

    expect(response.status()).toBe(400);
  });
});
