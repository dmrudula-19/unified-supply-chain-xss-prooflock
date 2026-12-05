const express = require("express");
const fs = require("fs");
const path = require("path");
const { spawn } = require("child_process");
const { analyzeFile } = require("../ast-engine/Parser.js");
const { inspectFile } = require("../ast-engine/untrusted_text_sanitizer.js");
const { runSandboxScript } = require("../engine/sandbox_runner.js");
const { createDynamicTelemetryRecord, writeDynamicTelemetryArtifact } = require("../engine/dynamic_telemetry.js");
const { runSupplyChainPipeline, writeSupplyChainDynamicTelemetry } = require("../engine/supply_chain_pipeline.js");

const app = express();
const PORT = process.env.PORT || 3000;
const ROOT = path.resolve(__dirname, "../..");
const FRONTEND_DIR = __dirname;
const AST_DIR = path.join(ROOT, "src", "ast-engine");
const ARTIFACT_DIR = path.join(ROOT, "artifacts");
const TELEMETRY_DIR = path.join(ROOT, "telemetry_artifacts");
const TEST_RESULTS_DIR = path.join(ROOT, "test-results");
const TELEMETRY_FILE = path.join(ARTIFACT_DIR, "latest_dynamic_telemetry.json");
const TEST_REPORT_FILE = path.join(ARTIFACT_DIR, "latest_test_results.json");
const WORKFLOW_FILE = path.join(ROOT, ".github", "workflows", "prooflock_ci.yml");
const PLAYWRIGHT_CLI = path.join(ROOT, "node_modules", "@playwright", "test", "cli.js");
const ARTIFACT_DIRS = [
  { name: "artifacts", path: ARTIFACT_DIR },
  { name: "telemetry_artifacts", path: TELEMETRY_DIR },
  { name: "test-results", path: TEST_RESULTS_DIR }
];

let activeTestRun = null;
let activeSupplyChainRun = false;
let latestSupplyChainError = null;

app.use(express.json({ limit: "32kb" }));
app.use(express.static(FRONTEND_DIR));

function readJson(filePath) {
  try {
    return JSON.parse(fs.readFileSync(filePath, "utf8"));
  } catch (error) {
    if (error.code === "ENOENT") return null;
    throw error;
  }
}

function listAstTargets() {
  const collectTargets = (directory) => fs.readdirSync(directory, { withFileTypes: true })
    .flatMap((entry) => {
      const entryPath = path.join(directory, entry.name);
      if (entry.isDirectory()) return collectTargets(entryPath);
      if (
        !entry.isFile() ||
        /_backup\.js$/i.test(entry.name) ||
        !/\.(?:js|jsx|ts|tsx)$/i.test(entry.name)
      ) {
        return [];
      }
      return [path.relative(ROOT, entryPath).split(path.sep).join("/")];
    });

  return collectTargets(AST_DIR).sort();
}

function listSandboxTargets() {
  return listAstTargets().filter((target) => target.endsWith(".js"));
}

function listSupplyChainTargets() {
  const targets = [];
  const lockfiles = ["package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml"];
  const addTarget = (directory) => {
    if (!fs.existsSync(path.join(directory, "package.json")) ||
        !lockfiles.some((name) => fs.existsSync(path.join(directory, name)))) return;
    const relativePath = path.relative(ROOT, directory).split(path.sep).join("/") || ".";
    targets.push({
      path: relativePath,
      name: relativePath === "." ? "Repository root" : relativePath
    });
  };
  const visit = (directory, depth) => {
    addTarget(directory);
    if (depth >= 6) return;
    fs.readdirSync(directory, { withFileTypes: true })
      .filter((entry) => entry.isDirectory() && !["node_modules", ".git"].includes(entry.name))
      .forEach((entry) => visit(path.join(directory, entry.name), depth + 1));
  };

  addTarget(ROOT);
  const testsDirectory = path.join(ROOT, "tests");
  if (fs.existsSync(testsDirectory)) visit(testsDirectory, 0);
  return targets.sort((left, right) => left.path.localeCompare(right.path));
}

const SUPPLY_CHAIN_TARGETS = listSupplyChainTargets();

function summarizeLegacyAst(output) {
  const match = (label) => {
    const result = output.match(new RegExp(`Total ${label}:\\s*(\\d+)`));
    return result ? Number(result[1]) : null;
  };
  const totalSources = match("sources");
  const totalSinks = match("sinks");
  const potentialFlows = match("source-to-sink flows");
  if (totalSources === null || totalSinks === null || potentialFlows === null) return null;
  return { totalSources, totalSinks, potentialFlows };
}

function describeAstStatus(summary) {
  if (
    summary.confirmedReachable === undefined &&
    summary.potentiallyReachable === undefined &&
    summary.unreachable === undefined
  ) {
    return summary.potentialFlows > 0 ? "Potential flows found" : "No reachable flows";
  }
  if (summary.confirmedReachable > 0) {
    return `${summary.confirmedReachable} confirmed reachable flow(s)`;
  }
  if (summary.potentiallyReachable > 0) {
    return `${summary.potentiallyReachable} potentially reachable flow(s)`;
  }
  if (summary.unreachable > 0) {
    return `${summary.unreachable} unreachable flow(s) filtered`;
  }
  return "No tainted source-to-sink flows";
}

function getLatestAstRun() {
  if (!fs.existsSync(ARTIFACT_DIR)) return null;
  const candidates = fs.readdirSync(ARTIFACT_DIR)
    .filter((name) => /^AST_Run_.*\.json$/i.test(name))
    .map((name) => ({
      name,
      filePath: path.join(ARTIFACT_DIR, name),
      modifiedAt: fs.statSync(path.join(ARTIFACT_DIR, name)).mtimeMs
    }))
    .sort((left, right) => right.modifiedAt - left.modifiedAt);

  if (!candidates.length) return null;
  const latest = candidates[0];
  const artifact = readJson(latest.filePath);
  if (!artifact) return null;

  const analysis = artifact.analysis || null;
  const summary = analysis ? analysis.summary : summarizeLegacyAst(artifact.output || "");
  return {
    artifact: latest.name,
    target: artifact.target || artifact.targetScript || null,
    timestamp: artifact.timestamp || new Date(latest.modifiedAt).toISOString(),
    exitCode: artifact.exitCode ?? artifact.exit_code ?? null,
    status: summary ? describeAstStatus(summary) : "Analysis report available",
    summary,
    sources: analysis ? analysis.sources : [],
    sinks: analysis ? analysis.sinks : [],
    sideEffects: analysis ? (analysis.side_effects || []) : [],
    exportedApi: analysis ? (analysis.exported_api || []) : [],
    textInspection: artifact.textInspection || null
  };
}

function listArtifacts() {
  return ARTIFACT_DIRS.flatMap((directory) => {
    if (!fs.existsSync(directory.path)) return [];
    return fs.readdirSync(directory.path, { withFileTypes: true })
      .filter((entry) => entry.isFile())
      .map((entry) => {
        const filePath = path.join(directory.path, entry.name);
        const stat = fs.statSync(filePath);
        return {
          id: `${directory.name}/${entry.name}`,
          name: entry.name,
          directory: directory.name,
          modifiedAt: stat.mtime.toISOString(),
          size: stat.size,
          url: `/api/artifacts/${encodeURIComponent(directory.name)}/${encodeURIComponent(entry.name)}`
        };
      });
  }).sort((left, right) => right.modifiedAt.localeCompare(left.modifiedAt));
}

function readWorkflow() {
  const content = fs.readFileSync(WORKFLOW_FILE, "utf8");
  const name = content.match(/^name:\s*(.+)$/m);
  const steps = [...content.matchAll(/^\s+- name:\s*(.+)$/gm)].map((match) => match[1].trim());
  return {
    name: name ? name[1].trim() : path.basename(WORKFLOW_FILE),
    file: ".github/workflows/prooflock_ci.yml",
    steps
  };
}

function readLatestTestRun() {
  const testReport = readJson(TEST_REPORT_FILE);
  if (testReport) return testReport;
  const playwrightLastRun = readJson(path.join(TEST_RESULTS_DIR, ".last-run.json"));
  if (!playwrightLastRun) return null;
  return {
    status: playwrightLastRun.status,
    failedTests: playwrightLastRun.failedTests || [],
    timestamp: fs.statSync(path.join(TEST_RESULTS_DIR, ".last-run.json")).mtime.toISOString(),
    source: "Playwright last-run summary"
  };
}

function readSupplyChainLatest() {
  const stage1 = readJson(path.join(ARTIFACT_DIR, "stage1_telemetry.json"));
  const stage2 = readJson(path.join(ARTIFACT_DIR, "stage2_telemetry.json"));
  const stage3 = readJson(path.join(ARTIFACT_DIR, "stage3_telemetry.json"));
  const stage4 = readJson(path.join(ARTIFACT_DIR, "stage4_telemetry.json"));
  const finalReport = readJson(path.join(ARTIFACT_DIR, "final_report.json"));
  if (!stage1 && !stage2 && !stage3 && !stage4 && !finalReport) return null;
  return {
    preExec: stage1?.preExec || null,
    stage1,
    stage2,
    stage3,
    stage4,
    finalReport
  };
}

app.get("/api/dashboard", (req, res, next) => {
  try {
    const telemetry = readJson(TELEMETRY_FILE);
    res.json({
      updatedAt: new Date().toISOString(),
      workflow: readWorkflow(),
      telemetry: telemetry ? {
        ...telemetry,
        updatedAt: fs.statSync(TELEMETRY_FILE).mtime.toISOString()
      } : null,
      ast: {
        targets: listAstTargets(),
        latest: getLatestAstRun()
      },
      supplyChain: readSupplyChainLatest(),
      supplyChainTargets: SUPPLY_CHAIN_TARGETS,
      supplyChainRunning: activeSupplyChainRun,
      supplyChainError: latestSupplyChainError,
      tests: {
        running: Boolean(activeTestRun),
        latest: readLatestTestRun()
      },
      artifacts: listArtifacts()
    });
  } catch (error) {
    next(error);
  }
});

app.post("/api/ast/analyze", (req, res, next) => {
  const { target } = req.body || {};
  if (typeof target !== "string" || !target.trim()) {
    return res.status(400).json({ error: "Select an AST JavaScript or TypeScript target." });
  }

  const targetPath = path.resolve(ROOT, target);
  const relativePath = path.relative(AST_DIR, targetPath);
  if (
    !relativePath ||
    relativePath.startsWith(`..${path.sep}`) ||
    path.isAbsolute(relativePath) ||
    !listAstTargets().includes(path.relative(ROOT, targetPath).split(path.sep).join("/"))
  ) {
    return res.status(400).json({ error: "Target must be a JavaScript or TypeScript file in src/ast-engine." });
  }

  try {
    const analysis = analyzeFile(targetPath);
    const textInspection = inspectFile(targetPath);
    const timestamp = new Date().toISOString();
    const artifactName = `AST_Run_${Date.now()}.json`;
    const report = {
      target: path.relative(ROOT, targetPath).split(path.sep).join("/"),
      timestamp,
      status: describeAstStatus(analysis.summary),
      analysis,
      textInspection
    };

    fs.mkdirSync(ARTIFACT_DIR, { recursive: true });
    fs.writeFileSync(path.join(ARTIFACT_DIR, artifactName), JSON.stringify(report, null, 2));
    return res.json({ ...report, artifact: artifactName });
  } catch (error) {
    if (error instanceof SyntaxError) {
      return res.status(422).json({ error: `AST parsing failed: ${error.message}` });
    }
    return next(error);
  }
});

app.post("/api/sandbox/run", async (req, res, next) => {
  const { target } = req.body || {};
  if (typeof target !== "string" || !target.trim()) {
    return res.status(400).json({ error: "Select a sandbox JavaScript target." });
  }

  const targetPath = path.resolve(ROOT, target);
  const relativeTarget = path.relative(ROOT, targetPath).split(path.sep).join("/");
  if (
    !listSandboxTargets().includes(relativeTarget)
  ) {
    return res.status(400).json({ error: "Sandbox target must be a .js file in src/ast-engine." });
  }

  try {
    const report = await runSandboxScript(targetPath, {
      cwd: ROOT,
      timeoutMs: 5000,
      relativeTarget
    });
    const timestamp = new Date();
    const artifactName = `Sandbox_Run_${timestamp.getTime()}.json`;
    const telemetry = createDynamicTelemetryRecord(report);

    fs.mkdirSync(ARTIFACT_DIR, { recursive: true });
    fs.mkdirSync(TELEMETRY_DIR, { recursive: true });
    fs.writeFileSync(
      path.join(ARTIFACT_DIR, artifactName),
      `${JSON.stringify(telemetry, null, 2)}\n`
    );
    writeDynamicTelemetryArtifact(TELEMETRY_FILE, telemetry);

    return res.json({
      ...telemetry,
      artifact: `artifacts/${artifactName}`
    });
  } catch (error) {
    const failedTelemetry = {
      target: relativeTarget,
      status: "EXECUTION_ERROR",
      runtime_status: "FAILED",
      exit_code: 1,
      exitCode: 1,
      runtimeOutputs: { stdout: "", stderr: error.message },
      monitorEvents: [],
      eBpfTelemetry: { status: "UNAVAILABLE", events: [] },
      network_egress: [],
      syscall_trace: [],
      syscall_trace_status: "UNAVAILABLE",
      canary_hits: 0,
      canary_evidence: []
    };
    writeDynamicTelemetryArtifact(TELEMETRY_FILE, failedTelemetry);
    return next(error);
  }
});

app.post("/api/supply-chain/run", async (req, res) => {
  if (activeSupplyChainRun) {
    return res.status(409).json({ error: "The supply-chain pipeline is already running." });
  }
  const { project } = req.body || {};
  const selectedProject = SUPPLY_CHAIN_TARGETS.find((target) => target.path === project);
  if (!selectedProject) {
    return res.status(400).json({ error: "Select an available project with a manifest and lockfile." });
  }

  const projectDirectory = path.resolve(ROOT, selectedProject.path);
  activeSupplyChainRun = true;
  latestSupplyChainError = null;
  try {
    const result = await runSupplyChainPipeline({ projectDirectory });
    const telemetry = writeSupplyChainDynamicTelemetry(result);
    const artifactName = `SupplyChain_Run_${Date.now()}.json`;
    fs.writeFileSync(
      path.join(ARTIFACT_DIR, artifactName),
      `${JSON.stringify({
        project: selectedProject.path,
        runId: result.finalReport.runId,
        status: result.finalReport.status,
        stage1: result.stage1,
        stage2: result.stage2,
        stage3: result.stage3,
        stage4: result.stage4,
        finalReport: result.finalReport
      }, null, 2)}\n`
    );
    return res.json({
      project: selectedProject.path,
      runId: result.finalReport.runId,
      status: result.finalReport.status,
      telemetry,
      artifact: `artifacts/${artifactName}`
    });
  } catch (error) {
    latestSupplyChainError = error.message;
    const timestamp = new Date().toISOString();
    const failure = {
      project: selectedProject.path,
      status: "PIPELINE_ERROR",
      error: error.message,
      timestamp
    };
    fs.mkdirSync(ARTIFACT_DIR, { recursive: true });
    fs.writeFileSync(
      path.join(ARTIFACT_DIR, `SupplyChain_Run_error_${Date.now()}.json`),
      `${JSON.stringify(failure, null, 2)}\n`
    );
    writeDynamicTelemetryArtifact(TELEMETRY_FILE, {
      target: "src/engine/supply_chain_pipeline.js",
      project: selectedProject.path,
      status: "PIPELINE_ERROR",
      runtime_status: "FAILED",
      exit_code: 1,
      runtimeOutputs: { stdout: "", stderr: error.message },
      network_egress: [],
      syscall_trace: [],
      syscall_trace_status: "UNAVAILABLE",
      canary_hits: 0,
      canary_evidence: []
    });
    console.error("Supply-chain pipeline API failed:", error.message);
    return res.status(500).json({ error: `Supply-chain pipeline failed: ${error.message}` });
  } finally {
    activeSupplyChainRun = false;
  }
});

app.post("/api/tests/run", (req, res) => {
  if (activeTestRun) {
    return res.status(409).json({ error: "The regression suite is already running." });
  }
  if (!fs.existsSync(PLAYWRIGHT_CLI)) {
    return res.status(500).json({ error: "Playwright is not installed. Install project dependencies first." });
  }

  const startedAt = new Date().toISOString();
  const child = spawn(process.execPath, [
    PLAYWRIGHT_CLI,
    "test",
    "tests/regression_test.spec.js",
    "tests/frontend_artifacts.spec.js",
    "tests/closed_loop.spec.js",
    "tests/xss_replay.spec.js",
    "tests/xss_vectors.spec.js",
    "tests/sandbox.spec.js",
    "tests/reachability.spec.js",
    "tests/literal_sanitizer.spec.js",
    "tests/runtime_drift.spec.js",
    "--reporter=json"
  ], {
    cwd: ROOT,
    env: {
      ...process.env,
      CI: process.env.CI || "1",
      PROOFLOCK_BASE_URL: `http://127.0.0.1:${PORT}`
    },
    stdio: ["ignore", "pipe", "pipe"]
  });
  activeTestRun = { startedAt, child };

  let stdout = "";
  let stderr = "";
  let finished = false;
  let timedOut = false;
  const appendOutput = (current, chunk) => `${current}${chunk.toString()}`.slice(-5_000_000);

  child.stdout.on("data", (chunk) => { stdout = appendOutput(stdout, chunk); });
  child.stderr.on("data", (chunk) => { stderr = appendOutput(stderr, chunk); });

  const timeout = setTimeout(() => {
    timedOut = true;
    child.kill();
  }, 120_000);

  const finish = (exitCode, spawnError) => {
    if (finished) return;
    finished = true;
    clearTimeout(timeout);
    activeTestRun = null;

    let report = null;
    try {
      report = JSON.parse(stdout);
    } catch (error) {
      report = null;
    }

    const stats = report && report.stats ? report.stats : {};
    const result = {
      status: spawnError || timedOut ? "error" : (exitCode === 0 ? "passed" : "failed"),
      command: "playwright test tests/regression_test.spec.js tests/frontend_artifacts.spec.js tests/closed_loop.spec.js tests/xss_replay.spec.js tests/xss_vectors.spec.js tests/sandbox.spec.js tests/reachability.spec.js tests/literal_sanitizer.spec.js tests/runtime_drift.spec.js --reporter=json",
      startedAt,
      finishedAt: new Date().toISOString(),
      exitCode: exitCode === null ? 1 : exitCode,
      passed: Number(stats.expected || 0),
      failed: Number(stats.unexpected || 0),
      flaky: Number(stats.flaky || 0),
      skipped: Number(stats.skipped || 0),
      durationMs: Number(stats.duration || 0),
      error: spawnError
        ? spawnError.message
        : timedOut ? "Playwright regression suite exceeded the 120-second limit." : null,
      stderr: stderr.trim().slice(-4000)
    };

    try {
      fs.mkdirSync(ARTIFACT_DIR, { recursive: true });
      fs.writeFileSync(TEST_REPORT_FILE, JSON.stringify(result, null, 2));
    } catch (error) {
      console.error("Could not save Playwright results:", error.message);
    }

    if (!res.headersSent) res.json(result);
  };

  child.once("error", (error) => finish(null, error));
  child.once("close", (code) => finish(code, null));
});

app.get("/api/artifacts/:directory/:name", (req, res, next) => {
  const directory = ARTIFACT_DIRS.find((item) => item.name === req.params.directory);
  const name = req.params.name;
  if (!directory || path.basename(name) !== name) {
    return res.status(400).json({ error: "Invalid artifact path." });
  }

  const artifact = listArtifacts().find((item) => item.id === `${directory.name}/${name}`);
  if (!artifact) return res.status(404).json({ error: "Artifact not found." });

  const filePath = path.join(directory.path, name);
  return res.download(filePath, name, (error) => {
    if (error && !res.headersSent) next(error);
  });
});

app.post("/api/vulnerable-sink", (req, res) => {
  const { payload } = req.body || {};
  if (typeof payload !== "string") {
    return res.status(400).json({ error: "Payload must be a string." });
  }
  const sanitized = payload
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
  return res.json({ status: "RENDERED_SAFE", sanitized });
});

app.post("/api/scan", (req, res) => {
  return res.status(501).json({
    error: "Payload scanning is not configured. Run AST analysis or the regression suite instead."
  });
});

app.use((error, req, res, next) => {
  console.error("Frontend API error:", error.message);
  if (res.headersSent) return next(error);
  return res.status(500).json({ error: "An internal dashboard error occurred." });
});

app.listen(PORT, () => {
  console.log(`ProofLock frontend running at http://localhost:${PORT}`);
});
