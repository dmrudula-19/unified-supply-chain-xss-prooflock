const { test, expect } = require("@playwright/test");

test.describe("ProofLock Phase 3 Sandbox Telemetry", () => {
  test("lists a pipeline project and rejects unapproved project paths", async ({ request }) => {
    const baseUrl = process.env.PROOFLOCK_BASE_URL || "http://127.0.0.1:3000";
    const dashboardResponse = await request.get(`${baseUrl}/api/dashboard`);
    expect(dashboardResponse.ok()).toBeTruthy();
    const dashboard = await dashboardResponse.json();
    expect(dashboard.supplyChainTargets).toContainEqual({
      path: ".",
      name: "Repository root"
    });
    expect(dashboard.ast.targets).toContain("src/ast-engine/fixtures/clean_test.js");
    expect(dashboard.ast.targets).toContain("src/ast-engine/fixtures/eval_test.js");
    expect(dashboard.ast.targets).not.toContain("src/ast-engine/Parser_backup.js");
    expect(dashboard.ast.targets).not.toContain("src/ast-engine/advanced_taint_parser_backup.js");

    const response = await request.post(`${baseUrl}/api/supply-chain/run`, {
      data: { project: "../src/engine" }
    });
    expect(response.status()).toBe(400);
  });

  test("includes review-text inspection in AST reports", async ({ request }) => {
    const baseUrl = process.env.PROOFLOCK_BASE_URL || "http://127.0.0.1:3000";
    const response = await request.post(`${baseUrl}/api/ast/analyze`, {
      data: { target: "src/ast-engine/fixtures/clean_test.js" }
    });

    expect(response.ok()).toBeTruthy();
    const report = await response.json();
    expect(report.target).toBe("src/ast-engine/fixtures/clean_test.js");
    expect(report.artifact).toMatch(/^AST_Run_\d+\.json$/);
    expect(report.textInspection.status).toBe("NO_SUSPICIOUS_TEXT");
    expect(report.textInspection.sanitizedSource).not.toContain("Welcome user");
    const artifactResponse = await request.get(`${baseUrl}/api/artifacts/artifacts/${report.artifact}`);
    expect(artifactResponse.ok()).toBeTruthy();
    expect((await artifactResponse.json()).target).toBe(report.target);
  });

  test("runs a clean target and records bounded execution evidence", async ({ request }) => {
    const baseUrl = process.env.PROOFLOCK_BASE_URL || "http://127.0.0.1:3000";
    const response = await request.post(`${baseUrl}/api/sandbox/run`, {
      data: { target: "src/ast-engine/fixtures/clean_test.js" }
    });

    expect(response.ok()).toBeTruthy();
    const report = await response.json();
    expect(report.target).toBe("src/ast-engine/fixtures/clean_test.js");
    expect(report.status).toBe("COMPLETED");
    expect(report.runtime_status).toBe("COMPLETED");
    expect(report.exitCode).toBe(0);
    expect(report.exit_code).toBe(0);
    expect(report.updated).toBeTruthy();
    expect(report.target).toBe("src/ast-engine/fixtures/clean_test.js");
    expect(report.network_egress).toEqual([]);
    expect(Array.isArray(report.syscall_trace)).toBe(true);
    expect(report.canary_hits).toBe(0);
    expect(report.canary_evidence).toEqual([]);
    expect(report.timedOut).toBe(false);
    expect(report.durationMs).toBeGreaterThanOrEqual(0);
    expect(report.mode).toBe("bounded-child-process");
    expect(["DRIFT_DETECTED", "MATCHED", "UNVERIFIED"]).toContain(report.capabilityDrift.status);
    expect(["AVAILABLE", "UNAVAILABLE"]).toContain(report.eBpfTelemetry.status);
    expect(report.securityEnforcement.networkPolicy).toContain("No OS/container network enforcement");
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
