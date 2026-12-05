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
    supplyChain: null,
    supplyChainTargets: [{ path: ".", name: "Repository root" }],
    supplyChainRunning: false,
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

test("labels AST fixtures and engine modules while analyzing the selected target", async ({ page }) => {
  const targets = [
    "src/ast-engine/Parser.js",
    "src/ast-engine/Parser_backup.js",
    "src/ast-engine/fixtures/clean_test.js",
    "src/ast-engine/fixtures/eval_test.js",
    "src/ast-engine/fixtures/advanced_taint_sample.js",
    "src/ast-engine/fixtures/sample.js",
    "src/ast-engine/fixtures/risky_test.js"
  ];
  const dashboard = {
    updatedAt: new Date().toISOString(),
    workflow: { name: "Test workflow", file: ".github/workflows/test.yml", steps: [] },
    telemetry: null,
    ast: { targets, latest: null },
    tests: { running: false, latest: null },
    supplyChain: null,
    supplyChainTargets: [{ path: ".", name: "Repository root" }],
    supplyChainRunning: false,
    artifacts: []
  };
  let analyzedTarget;
  const baseUrl = process.env.PROOFLOCK_BASE_URL || "http://127.0.0.1:3000";

  await page.route("**/api/dashboard", (route) =>
    route.fulfill({ contentType: "application/json", body: JSON.stringify(dashboard) })
  );
  await page.route("**/api/ast/analyze", async (route) => {
    analyzedTarget = route.request().postDataJSON().target;
    dashboard.ast.latest = {
      artifact: "AST_Run_demo.json",
      target: analyzedTarget,
      timestamp: new Date().toISOString(),
      summary: { totalSources: 0, totalSinks: 0, potentialFlows: 0 },
      sinks: [],
      sideEffects: [],
      exportedApi: []
    };
    await route.fulfill({ contentType: "application/json", body: JSON.stringify(dashboard.ast.latest) });
  });
  await page.goto(baseUrl);

  const targetSelect = page.locator("#ast-target");
  const sandboxSelect = page.locator("#sandbox-target");
  const fixtureOptions = targetSelect.locator('optgroup[label="Fixtures / Tests"] option');
  await expect(fixtureOptions).toHaveCount(5);
  await expect(fixtureOptions).toContainText([
    "Fixture: clean_test.js (Benign)",
    "Fixture: eval_test.js (Risky/Sink)",
    "Fixture: advanced_taint_sample.js",
    "Fixture: sample.js",
    "Fixture: risky_test.js (Risky/Sandbox)"
  ]);
  await expect(targetSelect.locator('optgroup[label="Analyzer Modules"] option')).toHaveCount(1);
  await expect(targetSelect.locator('option[value$="_backup.js"]')).toHaveCount(0);
  const sandboxFixtureOptions = sandboxSelect.locator('optgroup[label="Fixtures / Tests"] option');
  await expect(sandboxFixtureOptions).toHaveCount(5);
  await expect(sandboxSelect.locator('optgroup[label="Analyzer Modules"] option')).toContainText("Engine: Parser.js");
  await expect(sandboxSelect.locator('option[value$="_backup.js"]')).toHaveCount(0);
  await expect(sandboxSelect.locator('option[value="src/ast-engine/fixtures/risky_test.js"]'))
    .toContainText("Fixture: risky_test.js (Risky/Sandbox)");
  await expect(targetSelect.locator('option[value="src/ast-engine/fixtures/clean_test.js"]'))
    .toContainText("Fixture: clean_test.js (Benign)");

  await targetSelect.selectOption("src/ast-engine/fixtures/clean_test.js");
  await expect(page.locator("#ast-target-kind")).toContainText("Fixture: clean_test.js (Benign)");
  await page.locator("#ast-run-btn").click();
  await expect.poll(() => analyzedTarget).toBe("src/ast-engine/fixtures/clean_test.js");
  await expect(page.locator("#ast-run-status")).toContainText("Fixture: clean_test.js (Benign)");
  await expect(page.locator("#ast-run-status")).toContainText("src/ast-engine/fixtures/clean_test.js");
});

test("shows AST side effects and supply-chain/canary evidence", async ({ page }) => {
  const dashboard = {
    updatedAt: new Date().toISOString(),
    workflow: { name: "Test workflow", file: ".github/workflows/test.yml", steps: [] },
    telemetry: {
      target: "src/ast-engine/fixtures/clean_test.js",
      status: "COMPLETED",
      runtime_status: "COMPLETED",
      exit_code: 0,
      updated: new Date().toISOString(),
      network_egress: [
        { destination: "registry.npmjs.org", package: "package-one" },
        { destination: "registry.npmjs.org", package: "package-two" },
        { destination: "api.example.com", package: "package-three" }
      ],
      syscall_trace: [{ syscall: "execve", source: "eBPF" }],
      syscall_trace_status: "AVAILABLE",
      canary_hits: 2,
      canary_evidence: [{ type: "canary-environment-read", key: "PROOFLOCK_CANARY_AWS_KEY" }],
      monitorEvents: [{ type: "canary-hit", kind: "canary-environment-read" }],
      eBpfTelemetry: { events: ["canary-openat"] }
    },
    ast: {
      targets: ["src/ast-engine/fixtures/clean_test.js"],
      latest: {
        artifact: "AST_Run_test.json",
        target: "src/ast-engine/fixtures/clean_test.js",
        timestamp: new Date().toISOString(),
        status: "No tainted source-to-sink flows",
        summary: {
          totalSources: 0,
          totalSinks: 0,
          potentialFlows: 0,
          confirmedReachable: 0,
          potentiallyReachable: 0,
          unreachable: 0
        },
        sideEffects: [{
          kind: "environment",
          operation: "process.env read",
          line: 1,
          detail: "top-level environment access"
        }],
        exportedApi: [{ name: "publicHandler", kind: "named-export", line: 5 }],
        sinks: []
      }
    },
    supplyChain: {
      preExec: {
        status: "QUARANTINE",
        findings: [{ code: "persistence-path-target" }]
      },
      stage1: {
        status: "RISK_FOUND",
        totalDependencies: 3,
        dependencyGraph: [],
        findings: [{ code: "missing-or-invalid-integrity", package: "fixture-package", severity: "HIGH" }]
      },
      stage2: {
        status: "INCOMPLETE",
        checkedPackages: 1,
        results: [{ package: "fixture-package", risk: "HIGH", status: "AUDITED", flags: ["New package"] }]
      },
      stage3: {
        status: "COMPLETED_WITH_FINDINGS",
        results: [{
          project: "fixture-project",
          status: "PREPARATION_FAILED",
          preparation: { stderr: "Docker image pull failed\nAdditional diagnostic output" }
        }]
      },
      stage4: {
        status: "BLOCKED",
        summary: {
          dependencyCount: 3,
          registryPackagesChecked: 1,
          highRiskLockFindings: 2,
          highRiskRegistryPackages: 1,
          unknownRegistryPackages: 0,
          addedDependencies: 0,
          declaredDependenciesInInstall: 3,
          failedSandboxRuns: 1
        },
        stages: { stage1: "RISK_FOUND", stage2: "INCOMPLETE", stage3: "COMPLETED_WITH_FINDINGS" },
        evidenceFiles: ["stage1_telemetry.json", "final_report.json"]
      },
      finalReport: { status: "BLOCKED", runId: "fixture-run" }
    },
    tests: { running: false, latest: null },
    supplyChainTargets: [{ path: ".", name: "Repository root" }],
    supplyChainRunning: false,
    artifacts: []
  };
  const baseUrl = process.env.PROOFLOCK_BASE_URL || "http://127.0.0.1:3000";

  await page.route("**/api/dashboard", (route) =>
    route.fulfill({ contentType: "application/json", body: JSON.stringify(dashboard) })
  );
  await page.goto(baseUrl);

  await expect(page.locator("#ast-result")).toContainText("process.env read");
  await expect(page.locator("#ast-result")).toContainText("publicHandler");
  await expect(page.locator("#ast-result")).toContainText("Fixture: clean_test.js (Benign)");
  await expect(page.locator("#telemetry-details")).toContainText("src/ast-engine/fixtures/clean_test.js");
  await expect(page.locator("#telemetry-details")).toContainText("Fixture: clean_test.js (Benign)");
  await expect(page.locator("#telemetry-details")).toContainText("Exit code");
  await expect(page.locator("#metric-telemetry-note")).toContainText("Exit code 0");
  await expect(page.locator("#telemetry-details")).toContainText("Canary hits");
  await expect(page.locator("#telemetry-details")).toContainText("3 attempts");
  await expect(page.locator("#telemetry-details")).toContainText("registry.npmjs.org, api.example.com");
  await expect(page.locator("#telemetry-details")).toContainText("execve");
  await expect(page.locator("#telemetry-details")).toContainText("PROOFLOCK_CANARY_AWS_KEY");
  const egressDetails = page.locator("#network-egress-details");
  await expect(egressDetails).not.toHaveAttribute("open", "");
  await expect(egressDetails).toHaveAttribute("data-dropdown-id", "telemetry-network-egress");
  await expect(egressDetails.locator("summary")).toContainText("View egress entries (3)");
  await expect(egressDetails.locator("ul")).not.toBeVisible();
  await egressDetails.locator("summary").click();
  await expect(egressDetails.locator("ul")).toBeVisible();
  await expect(egressDetails.locator("ul")).toContainText("package-three");
  await expect(page.locator("#supply-chain-details")).toContainText("Tier 1 · Manifest and lockfile audit");
  await expect(page.locator("#supply-chain-details")).toContainText("fixture-package");
  await expect(page.locator("#supply-chain-details")).toContainText("New package");
  await expect(page.locator("#supply-chain-details")).toContainText("HIGH 1");
  await expect(page.locator("#supply-chain-details")).toContainText("AUDITED: 1");
  await expect(page.locator("#supply-chain-details")).toContainText("PREPARATION_FAILED");
  await expect(page.locator("#supply-chain-details")).toContainText("Docker image pull failed");
  await expect(page.locator("#supply-chain-details")).toContainText("High-risk registry packages");
  await expect(page.locator("#supply-chain-details")).toContainText("Declared dependencies");
  await expect(page.locator("#supply-chain-details")).toContainText("Declared in install");
  await expect(page.locator("#supply-chain-details")).toContainText("persistence-path-target");
  await expect(page.locator("#supply-chain-status")).toContainText("BLOCKED");
  const tierCards = page.locator(".pipeline-tier");
  await expect(tierCards).toHaveCount(4);
  for (const card of await tierCards.all()) {
    await expect(card.locator(":scope > details")).not.toHaveAttribute("open", "");
    await expect(card.locator(".pipeline-tier-header .pipeline-tier-badge")).not.toBeEmpty();
    await expect(card.locator(".pipeline-tier-summary")).not.toBeEmpty();
    await expect(card.locator(".pipeline-tier-metrics > div").first()).toBeVisible();
  }
  const tier4Details = tierCards.nth(3).locator(":scope > details");
  await tier4Details.locator("summary").first().click();
  const evidenceDetails = page.locator(".pipeline-evidence-disclosure");
  await expect(evidenceDetails).toHaveAttribute("data-dropdown-id", "supply-chain-tier-4-evidence");
  await expect(evidenceDetails).not.toHaveAttribute("open", "");
  await expect(evidenceDetails.locator("ul")).not.toBeVisible();
  await evidenceDetails.locator("summary").click();
  await expect(evidenceDetails.locator("ul")).toContainText("final_report.json");
  const packageDetails = page.locator("#tier2-package-details");
  await expect(packageDetails).not.toHaveAttribute("open", "");
  await expect(packageDetails).toHaveAttribute("data-dropdown-id", "supply-chain-tier-2");
  await expect(packageDetails.locator("summary")).toContainText("View checked packages (1)");
  await expect(packageDetails.locator("table")).not.toBeVisible();
  await packageDetails.locator("summary").click();
  await expect(packageDetails.locator("table")).toBeVisible();
  await expect(packageDetails.locator("table")).toContainText("fixture-package");

  await egressDetails.evaluate((element) => { element.dataset.refreshProbe = "preserved"; });
  await packageDetails.evaluate((element) => { element.dataset.refreshProbe = "preserved"; });
  await page.locator("#refresh-btn").click();
  await expect(egressDetails).toHaveAttribute("data-refresh-probe", "preserved");
  await expect(packageDetails).toHaveAttribute("data-refresh-probe", "preserved");
  await expect(egressDetails).toHaveAttribute("open", "");
  await expect(packageDetails).toHaveAttribute("open", "");
  await expect(evidenceDetails).toHaveAttribute("open", "");

  dashboard.telemetry.network_egress.push({ destination: "new.example.org", package: "package-four" });
  dashboard.supplyChain.stage2.checkedPackages = 2;
  dashboard.supplyChain.stage2.results.push({
    package: "new-package",
    risk: "LOW",
    status: "AUDITED",
    flags: []
  });
  dashboard.supplyChain.stage4.evidenceFiles.push("stage2_telemetry.json");
  await page.locator("#refresh-btn").click();
  await expect(egressDetails).toHaveAttribute("open", "");
  await expect(egressDetails.locator("ul")).toContainText("package-four");
  await expect(packageDetails).toHaveAttribute("open", "");
  await expect(packageDetails.locator("table")).toContainText("new-package");
  await expect(evidenceDetails).toHaveAttribute("open", "");
  await expect(evidenceDetails.locator("ul")).toContainText("stage2_telemetry.json");
  await egressDetails.locator("summary").click();
  await expect(egressDetails).not.toHaveAttribute("open", "");
  await page.locator("#refresh-btn").click();
  await expect(egressDetails).not.toHaveAttribute("open", "");
});

test("runs the supply-chain pipeline and refreshes tier results, telemetry, and artifacts", async ({ page }) => {
  const today = localDateKey(new Date());
  const dashboard = {
    updatedAt: new Date().toISOString(),
    workflow: { name: "Test workflow", file: ".github/workflows/test.yml", steps: [] },
    telemetry: null,
    ast: { targets: [], latest: null },
    tests: { running: false, latest: null },
    supplyChain: null,
    supplyChainTargets: [{ path: ".", name: "Repository root" }],
    supplyChainRunning: false,
    artifacts: []
  };
  const baseUrl = process.env.PROOFLOCK_BASE_URL || "http://127.0.0.1:3000";

  await page.route("**/api/dashboard", (route) =>
    route.fulfill({ contentType: "application/json", body: JSON.stringify(dashboard) })
  );
  await page.route("**/api/supply-chain/run", async (route) => {
    expect(route.request().method()).toBe("POST");
    expect(route.request().postDataJSON()).toEqual({ project: "." });
    await new Promise((resolve) => setTimeout(resolve, 200));
    const updatedAt = new Date().toISOString();
    const artifact = {
      id: "artifacts/SupplyChain_Run_fixture.json",
      name: "SupplyChain_Run_fixture.json",
      directory: "artifacts",
      modifiedAt: updatedAt,
      size: 1024,
      url: "/api/artifacts/artifacts/SupplyChain_Run_fixture.json"
    };
    dashboard.supplyChain = {
      stage1: { status: "AUDITED", projectName: "prooflock-fixture", totalDependencies: 2, dependencyGraph: [], findings: [] },
      stage2: { status: "COMPLETED", checkedPackages: 1, results: [{ package: "fixture-package", status: "AUDITED", risk: "LOW", flags: [] }] },
      stage3: { status: "COMPLETED", declaredDependencyCount: 2, results: [{ project: "prooflock-fixture", status: "COMPLETED" }] },
      stage4: { status: "COMPLETED", project: ".", summary: { dependencyCount: 2 }, stages: { stage1: "AUDITED", stage2: "COMPLETED", stage3: "COMPLETED" } },
      finalReport: { status: "COMPLETED", project: ".", runId: "ui-run", completedAt: updatedAt, summary: { dependencyCount: 2 }, stages: { stage1: "AUDITED", stage2: "COMPLETED", stage3: "COMPLETED" }, evidenceFiles: ["final_report.json"] }
    };
    dashboard.telemetry = {
      target: "src/engine/supply_chain_pipeline.js",
      runtime_status: "COMPLETED",
      exit_code: 0,
      updated: updatedAt,
      network_egress: [],
      syscall_trace: [],
      canary_hits: 0,
      canary_evidence: []
    };
    dashboard.artifacts = [artifact];
    await route.fulfill({ contentType: "application/json", body: JSON.stringify({ status: "COMPLETED", artifact: artifact.url }) });
  });

  await page.goto(baseUrl);
  await expect(page.locator("#supply-chain-target")).toHaveValue(".");
  await page.getByRole("button", { name: "Run pipeline" }).click();
  await expect(page.getByRole("button", { name: "Pipeline running…" })).toBeDisabled();
  await expect(page.locator("#supply-chain-details")).toContainText("fixture-package");
  await expect(page.locator("#supply-chain-status")).toContainText("COMPLETED");
  await expect(page.locator("#telemetry-details")).toContainText("src/engine/supply_chain_pipeline.js");
  await expect(page.locator("#artifact-list")).toContainText("SupplyChain_Run_fixture.json");
  await expect(page.locator("#artifact-date")).toHaveValue(today);
});
