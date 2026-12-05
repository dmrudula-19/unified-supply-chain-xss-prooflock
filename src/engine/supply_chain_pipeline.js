const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { analyzeProject } = require("./dependency_analyzer.js");
const { checkRegistryMetadata } = require("./maintainer_risk.js");
const { runProjectInstallSandbox } = require("./install_sandbox.js");
const { writeDynamicTelemetryArtifact } = require("./dynamic_telemetry.js");

const ROOT = path.resolve(__dirname, "../..");
const ARTIFACT_DIR = path.join(ROOT, "artifacts");

function writeArtifact(name, record, artifactDir = ARTIFACT_DIR) {
  fs.mkdirSync(artifactDir, { recursive: true });
  const filePath = path.join(artifactDir, name);
  const temporaryPath = `${filePath}.${process.pid}.tmp`;
  fs.writeFileSync(temporaryPath, `${JSON.stringify(record, null, 2)}\n`);
  fs.renameSync(temporaryPath, filePath);
  return filePath;
}

async function mapWithConcurrency(items, concurrency, callback) {
  const results = new Array(items.length);
  let nextIndex = 0;
  const workers = Array.from({ length: Math.min(concurrency, items.length) }, async () => {
    while (true) {
      const index = nextIndex++;
      if (index >= items.length) return;
      results[index] = await callback(items[index], index);
    }
  });
  await Promise.all(workers);
  return results;
}

function numericEnv(name, fallback, min, max) {
  const value = Number(process.env[name]);
  return Number.isInteger(value) ? Math.min(Math.max(value, min), max) : fallback;
}

function manifestResult(projectDirectory, runId) {
  const analysis = analyzeProject(projectDirectory);
  return { runId, stage: 1, stageName: "manifest-and-lockfile-audit", ...analysis };
}

function compareDependencyGraphs(currentGraph, baselineGraph) {
  const current = new Map(currentGraph.map((item) => [item.packagePath, item]));
  const baseline = new Map(baselineGraph.map((item) => [item.packagePath, item]));
  const added = [];
  const removed = [];
  const changed = [];

  for (const [packagePath, item] of current) {
    const previous = baseline.get(packagePath);
    if (!previous) {
      added.push(item);
    } else if (previous.name !== item.name || previous.version !== item.version) {
      changed.push({ packagePath, previous, current: item });
    }
  }
  for (const [packagePath, item] of baseline) {
    if (!current.has(packagePath)) removed.push(item);
  }
  return {
    status: added.length || removed.length || changed.length ? "CHANGED" : "UNCHANGED",
    added,
    removed,
    changed
  };
}

function readBaselineGraph(options) {
  if (options.baselineDependencyGraph !== undefined) {
    if (!Array.isArray(options.baselineDependencyGraph)) {
      throw new TypeError("baselineDependencyGraph must be an array.");
    }
    return options.baselineDependencyGraph;
  }
  const baselinePath = options.baselineReportPath || process.env.PROOFLOCK_BASELINE_REPORT;
  if (!baselinePath) return null;
  const report = JSON.parse(fs.readFileSync(path.resolve(baselinePath), "utf8"));
  const graph = report.dependencyGraph || report.stage1?.dependencyGraph;
  if (!Array.isArray(graph)) {
    throw new TypeError("Baseline report must contain a dependencyGraph array.");
  }
  return graph;
}

function writeSupplyChainDynamicTelemetry(result, artifactDir = ARTIFACT_DIR) {
  const stage3Results = result.stage3.results || [];
  const monitorEvents = stage3Results.flatMap((stage) => stage.monitorEvents || []);
  const networkEgress = (result.stage2.results || []).map((packageResult) => ({
    source: "npm registry metadata check",
    destination: "registry.npmjs.org",
    package: packageResult.package,
    status: packageResult.status
  }));
  const exitCode = result.finalReport.status === "BLOCKED" ? 1 : 0;
  return writeDynamicTelemetryArtifact(
    path.join(artifactDir, "latest_dynamic_telemetry.json"),
    {
      target: path.relative(ROOT, __filename).split(path.sep).join("/"),
      project: result.finalReport.project,
      status: result.finalReport.status,
      runtime_status: exitCode === 0 ? "COMPLETED" : "FAILED",
      exit_code: exitCode,
      pipeline_status: result.finalReport.status,
      monitorEvents,
      network_egress: networkEgress,
      network_egress_status: "Registry metadata checks and isolated lifecycle monitor events.",
      syscall_trace: [],
      syscall_trace_status: "UNAVAILABLE"
    }
  );
}

async function runSupplyChainPipeline(options = {}) {
  const runId = options.runId || crypto.randomUUID();
  const projectDirectory = path.resolve(options.projectDirectory || ROOT);
  const projectPath = path.relative(ROOT, projectDirectory).split(path.sep).join("/") || ".";
  const artifactDir = path.resolve(options.artifactDir || ARTIFACT_DIR);
  const registryCheck = options.registryCheck || checkRegistryMetadata;
  const sandboxRun = options.sandboxRun || runProjectInstallSandbox;
  const registryConcurrency = options.registryConcurrency ||
    numericEnv("PROOFLOCK_REGISTRY_CONCURRENCY", 4, 1, 16);
  const blockOnHighRisk = options.blockOnHighRisk ??
    process.env.PROOFLOCK_BLOCK_ON_HIGH_RISK !== "false";
  const startedAt = new Date();
  const baselineGraph = readBaselineGraph(options);
  const allowNewDependencies = options.allowNewDependencies ??
    process.env.PROOFLOCK_ALLOW_NEW_DEPENDENCIES === "true";
  const allowDependencyChanges = options.allowDependencyChanges ??
    process.env.PROOFLOCK_ALLOW_DEPENDENCY_CHANGES === "true";
  let stage1;
  let stage2;
  let stage3;

  try {
    stage1 = manifestResult(projectDirectory, runId);
  } catch (error) {
    stage1 = {
      runId,
      stage: 1,
      stageName: "manifest-and-lockfile-audit",
      status: "ERROR",
      error: error.message
    };
  }
  stage1.dependencyDiff = baselineGraph
    ? compareDependencyGraphs(stage1.dependencyGraph || [], baselineGraph)
    : { status: "BASELINE_NOT_CONFIGURED", added: [], removed: [], changed: [] };
  writeArtifact("stage1_telemetry.json", stage1, artifactDir);

  if (stage1.status === "ERROR") {
    stage2 = {
      runId,
      stage: 2,
      stageName: "registry-maintainer-risk",
      status: "SKIPPED",
      reason: "Stage 1 did not produce dependency data."
    };
  } else {
    const packages = Array.isArray(stage1.registryPackages)
      ? stage1.registryPackages
      : stage1.dependencies.map((dependency) => dependency.name);
    const results = await mapWithConcurrency(packages, registryConcurrency, async (name) => {
      try {
        return await registryCheck(name, options.registryOptions || {});
      } catch (error) {
        return { package: name, status: "REGISTRY_ERROR", risk: "UNKNOWN", error: error.message };
      }
    });
    const incomplete = results.some((result) =>
      ["REGISTRY_ERROR", "INVALID_METADATA", "UNKNOWN"].includes(result.status) || result.risk === "UNKNOWN"
    );
    stage2 = {
      runId,
      stage: 2,
      stageName: "registry-maintainer-risk",
      status: incomplete ? "INCOMPLETE" : "COMPLETED",
      checkedPackages: results.length,
      results
    };
  }
  writeArtifact("stage2_telemetry.json", stage2, artifactDir);

  if (stage1.status === "ERROR") {
    stage3 = {
      runId,
      stage: 3,
      stageName: "isolated-lifecycle-install",
      status: "SKIPPED",
      reason: "Stage 1 did not produce lockfile-resolved packages."
    };
  } else {
    let result;
    try {
      result = await sandboxRun(projectDirectory, options.sandboxOptions || {});
    } catch (error) {
      result = { status: "SANDBOX_ERROR", error: error.message };
    }
    stage3 = {
      runId,
      stage: 3,
      stageName: "isolated-lifecycle-install",
      status: result.status === "COMPLETED" ? "COMPLETED" : "COMPLETED_WITH_FINDINGS",
      declaredDependencyCount: stage1.totalDependencies || 0,
      results: [result]
    };
  }
  writeArtifact("stage3_telemetry.json", stage3, artifactDir);

  const highRiskLockFindings = (stage1.findings || [])
    .filter((finding) => finding.severity === "HIGH");
  const highRiskRegistryPackages = (stage2.results || [])
    .filter((result) => result.risk === "HIGH");
  const unknownRegistryPackages = (stage2.results || [])
    .filter((result) => result.risk === "UNKNOWN");
  const failedSandboxRuns = (stage3.results || [])
    .filter((result) => result.status !== "COMPLETED");
  const blocked = stage1.status === "ERROR" ||
    stage2.status === "INCOMPLETE" ||
    failedSandboxRuns.length > 0 ||
    (stage1.dependencyDiff.added.length > 0 && !allowNewDependencies) ||
    (stage1.dependencyDiff.changed.length > 0 && !allowDependencyChanges) ||
    (blockOnHighRisk && (highRiskLockFindings.length > 0 || highRiskRegistryPackages.length > 0));
  const completedAt = new Date();
  const stage4 = {
    pipeline: "ProofLock Supply-Chain Ingestion and Installation Security",
    runId,
    project: projectPath,
    stage: 4,
    stageName: "policy-decision-and-evidence-aggregation",
    status: blocked ? "BLOCKED" : "COMPLETED",
    startedAt: startedAt.toISOString(),
    completedAt: completedAt.toISOString(),
    durationMs: completedAt.getTime() - startedAt.getTime(),
    policy: { blockOnHighRisk, allowNewDependencies, allowDependencyChanges },
    summary: {
      dependencyCount: stage1.totalDependencies || 0,
      registryPackagesChecked: stage2.checkedPackages || 0,
      highRiskLockFindings: highRiskLockFindings.length,
      highRiskRegistryPackages: highRiskRegistryPackages.length,
      unknownRegistryPackages: unknownRegistryPackages.length,
      addedDependencies: stage1.dependencyDiff.added.length,
      declaredDependenciesInInstall: stage3.declaredDependencyCount || 0,
      failedSandboxRuns: failedSandboxRuns.length
    },
    stages: {
      stage1: stage1.status,
      stage2: stage2.status,
      stage3: stage3.status
    },
    evidenceFiles: [
      "stage1_telemetry.json",
      "stage2_telemetry.json",
      "stage3_telemetry.json",
      "stage4_telemetry.json",
      "final_report.json"
    ]
  };
  writeArtifact("stage4_telemetry.json", stage4, artifactDir);
  const finalReport = {
    pipeline: "ProofLock Supply-Chain Ingestion and Installation Security",
    runId,
    project: projectPath,
    status: stage4.status,
    startedAt: startedAt.toISOString(),
    completedAt: completedAt.toISOString(),
    summary: stage4.summary,
    stages: stage4.stages,
    dependencyGraph: stage1.dependencyGraph || [],
    dependencyDiff: stage1.dependencyDiff,
    evidenceFiles: stage4.evidenceFiles
  };
  writeArtifact("final_report.json", finalReport, artifactDir);
  return { stage1, stage2, stage3, stage4, finalReport };
}

if (require.main === module) {
  runSupplyChainPipeline().then((result) => {
    console.log(JSON.stringify(result.finalReport, null, 2));
    const telemetry = writeSupplyChainDynamicTelemetry(result);
    const exitCode = telemetry.exit_code;
    if (exitCode !== 0) process.exitCode = exitCode;
  }).catch((error) => {
    writeDynamicTelemetryArtifact(
      path.join(ARTIFACT_DIR, "latest_dynamic_telemetry.json"),
      {
        target: path.relative(ROOT, __filename).split(path.sep).join("/"),
        status: "PIPELINE_ERROR",
        runtime_status: "FAILED",
        exit_code: 1,
        runtimeOutputs: { stdout: "", stderr: error.message },
        monitorEvents: [],
        network_egress: [],
        network_egress_status: "No outbound attempts were recorded.",
        syscall_trace: [],
        syscall_trace_status: "UNAVAILABLE"
      }
    );
    console.error("Supply-chain pipeline failed:", error);
    process.exitCode = 1;
  });
}

module.exports = {
  runSupplyChainPipeline,
  mapWithConcurrency,
  writeArtifact,
  writeSupplyChainDynamicTelemetry,
  compareDependencyGraphs,
  readBaselineGraph
};
