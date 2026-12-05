import { fetchDashboard, runAstAnalysis, runRegressionSuite, runSandboxTarget, runSupplyChain } from "./api.js";

let refreshInProgress = false;
let artifactRecords = [];
const openDropdownIds = new Set();
let lastTelemetrySnapshot;
let lastSupplyChainSnapshot;
const FIXTURE_SCENARIOS = {
  "clean_test.js": "Benign",
  "eval_test.js": "Risky/Sink",
  "risky_test.js": "Risky/Sandbox",
  "safe-sample.js": "Benign",
  "sanitized_test.js": "Sanitized",
  "single_vuln.js": "Risky/Sink",
  "vulnerable_test.js": "Risky/Sink"
};

document.addEventListener("toggle", (event) => {
  const details = event.target;
  if (!(details instanceof HTMLDetailsElement)) return;

  const dropdownId = details.dataset.dropdownId;
  if (!dropdownId) return;
  if (details.open) openDropdownIds.add(dropdownId);
  else openDropdownIds.delete(dropdownId);
}, true);

function restoreOpenDropdowns(container) {
  container.querySelectorAll("details[data-dropdown-id]").forEach((details) => {
    details.open = openDropdownIds.has(details.dataset.dropdownId);
  });
}

function localDateKey(date) {
  const year = date.getFullYear();
  const month = String(date.getMonth() + 1).padStart(2, "0");
  const day = String(date.getDate()).padStart(2, "0");
  return `${year}-${month}-${day}`;
}

function artifactDateKey(timestamp) {
  const date = new Date(timestamp);
  return Number.isNaN(date.getTime()) ? "" : localDateKey(date);
}

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function formatTimestamp(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return new Intl.DateTimeFormat(undefined, {
    dateStyle: "medium",
    timeStyle: "short"
  }).format(date);
}

function setBadge(element, text, tone = "neutral") {
  element.textContent = text;
  element.className = `metric-delta ${tone}`;
}

function renderWorkflow(workflow, latestTest) {
  document.getElementById("workflow-title").textContent = workflow.name;
  document.getElementById("workflow-source").textContent = workflow.file;
  const steps = document.getElementById("workflow-steps");
  steps.innerHTML = workflow.steps.map((name, index) => {
    const isTestStep = /playwright|regression|test suite/i.test(name);
    const testStatus = isTestStep && latestTest ? latestTest.status : "configured";
    const label = testStatus === "configured" ? "Configured" : testStatus;
    return `
      <article class="workflow-step">
        <span class="step-index">${String(index + 1).padStart(2, "0")}</span>
        <span class="step-name">${escapeHtml(name)}</span>
        <span class="step-status ${escapeHtml(testStatus)}">${escapeHtml(label)}</span>
      </article>
    `;
  }).join("");
}

function renderAstTargets(targets) {
  const select = document.getElementById("ast-target");
  const sandboxSelect = document.getElementById("sandbox-target");
  const activeTargets = targets.filter((target) => !/_backup\.js$/i.test(getTargetFilename(target)));
  const sandboxTargets = activeTargets.filter((target) => target.endsWith(".js"));
  const selected = select.value;
  const sandboxSelected = sandboxSelect.value;
  select.innerHTML = renderTargetOptions(activeTargets, "No JavaScript or TypeScript targets found");
  sandboxSelect.innerHTML = renderTargetOptions(sandboxTargets, "No JavaScript sandbox targets found");
  if (activeTargets.includes(selected)) select.value = selected;
  if (sandboxTargets.includes(sandboxSelected)) sandboxSelect.value = sandboxSelected;
  updateAstTargetKind();
}

function renderTargetOptions(targets, emptyLabel) {
  if (!targets.length) return `<option value="">${escapeHtml(emptyLabel)}</option>`;
  const groups = [
    { key: "fixtures", label: "Fixtures / Tests" },
    { key: "engine", label: "Analyzer Modules" },
    { key: "other", label: "Other Targets" }
  ];
  const groupedTargets = { fixtures: [], engine: [], other: [] };
  targets.forEach((target) => groupedTargets[classifyTargetPath(target)].push(target));
  return groups
    .filter(({ key }) => groupedTargets[key].length)
    .map(({ key, label }) => `
      <optgroup label="${label}">
        ${groupedTargets[key].map((target) =>
          `<option value="${escapeHtml(target)}">${escapeHtml(formatTargetLabel(target))}</option>`
        ).join("")}
      </optgroup>
    `).join("");
}

function getTargetFilename(target) {
  return String(target ?? "").replaceAll("\\", "/").split("/").pop() || "";
}

function classifyTargetPath(target) {
  const normalizedPath = String(target ?? "").replaceAll("\\", "/");
  const segments = normalizedPath.split("/").filter(Boolean);
  if (segments.some((segment) => segment.toLowerCase() === "fixtures")) return "fixtures";
  if (
    segments.length === 3 &&
    segments[0] === "src" &&
    segments[1] === "ast-engine" &&
    !/_backup\.js$/i.test(segments[2])
  ) {
    return "engine";
  }
  return "other";
}

function formatTargetLabel(target) {
  const normalizedPath = String(target ?? "").replaceAll("\\", "/");
  const filename = getTargetFilename(normalizedPath);
  const targetKind = classifyTargetPath(normalizedPath);
  if (targetKind === "engine") return `Engine: ${filename}`;
  if (targetKind === "fixtures") {
    const scenario = FIXTURE_SCENARIOS[filename];
    return `Fixture: ${filename}${scenario ? ` (${scenario})` : ""}`;
  }
  return `Target: ${normalizedPath}`;
}

function updateAstTargetKind() {
  const target = document.getElementById("ast-target").value;
  const label = document.getElementById("ast-target-kind");
  if (!target) {
    label.textContent = "Choose a target to see whether it is a fixture/test case or source module.";
    return;
  }
  label.textContent = `Selected target: ${formatTargetLabel(target)} · ${target}`;
}

function renderAstResult(ast) {
  const result = document.getElementById("ast-result");
  const latest = ast.latest;
  if (!latest) {
    result.textContent = "No AST report exists yet. Run an analysis to create the first report.";
    document.getElementById("ast-run-status").textContent = "Not run";
    document.getElementById("metric-flows").textContent = "—";
    setBadge(document.getElementById("metric-ast-note"), "No AST report", "neutral");
    return;
  }

  const summary = latest.summary;
  document.getElementById("ast-run-status").textContent =
    `${latest.target ? `${formatTargetLabel(latest.target)} · ${latest.target} · ` : "AST analysis · "}${formatTimestamp(latest.timestamp)}`;
  if (!summary) {
    result.innerHTML = `<p>Latest report: <a href="/api/artifacts/artifacts/${encodeURIComponent(latest.artifact)}">${escapeHtml(latest.artifact)}</a></p><p>Summary data is not available in this report format.</p>`;
    document.getElementById("metric-flows").textContent = "—";
    setBadge(document.getElementById("metric-ast-note"), "Legacy report", "neutral");
    return;
  }

  document.getElementById("metric-flows").textContent = summary.potentialFlows;
  setBadge(
    document.getElementById("metric-ast-note"),
    `${summary.totalSources} sources · ${summary.totalSinks} sinks`,
    summary.potentialFlows ? "delta-bad" : "delta-ok"
  );
  const sinkRows = (latest.sinks || []).map((sink) => {
    const trace = sink.trace
      ? [
          ...sink.trace.calls.map((call) => `${call.caller} -> ${call.callee}`),
          ...sink.trace.dataFlow
        ].join(" -> ")
      : sink.variable || "—";
    return `
    <tr>
      <td>${escapeHtml(sink.name)}</td>
      <td>${escapeHtml(sink.line)}</td>
      <td>${escapeHtml(sink.classification || "No tainted flow")}</td>
      <td>${escapeHtml(trace)}</td>
    </tr>
  `;
  }).join("");
  const textInspection = latest.textInspection;
  const textFindings = (textInspection?.findings || []).map((finding) => `
    <tr>
      <td>${escapeHtml(finding.type)}</td>
      <td>${escapeHtml(finding.line)}</td>
      <td>${escapeHtml(finding.signals.join(", "))}</td>
      <td>${escapeHtml(finding.status)}</td>
    </tr>
  `).join("");
  const sideEffectRows = (latest.sideEffects || []).map((effect) => `
    <tr>
      <td>${escapeHtml(effect.kind)}</td>
      <td>${escapeHtml(effect.operation)}</td>
      <td>${escapeHtml(effect.line)}</td>
      <td>${escapeHtml(effect.detail || "Import-time/top-level execution")}</td>
    </tr>
  `).join("");
  const exportedApiRows = (latest.exportedApi || []).map((item) => `
    <tr>
      <td>${escapeHtml(item.name)}</td>
      <td>${escapeHtml(item.kind)}</td>
      <td>${escapeHtml(item.line)}</td>
    </tr>
  `).join("");
  result.innerHTML = `
    <div class="analysis-summary">
      <span><strong>${escapeHtml(summary.totalSources)}</strong> sources</span>
      <span><strong>${escapeHtml(summary.totalSinks)}</strong> sinks</span>
      <span><strong>${escapeHtml(summary.potentialFlows)}</strong> potential flows</span>
    </div>
    <p class="result-caption">${escapeHtml(latest.status)} · ${latest.target ? `${escapeHtml(formatTargetLabel(latest.target))} · ${escapeHtml(latest.target)}` : ""}</p>
    <p class="result-caption">${escapeHtml(summary.confirmedReachable || 0)} confirmed · ${escapeHtml(summary.potentiallyReachable || 0)} potential · ${escapeHtml(summary.unreachable || 0)} unreachable</p>
    ${textInspection ? `<p class="result-caption">Comment/literal inspection: ${escapeHtml(textInspection.status)} · ${escapeHtml(textInspection.findingCount)} quarantined item(s)</p>${textFindings ? `<div class="table-wrap"><table class="data-table"><thead><tr><th>Text type</th><th>Line</th><th>Signals</th><th>Status</th></tr></thead><tbody>${textFindings}</tbody></table></div>` : ""}` : ""}
    ${sideEffectRows ? `<div class="table-wrap"><table class="data-table"><thead><tr><th>Side-effect kind</th><th>Operation</th><th>Line</th><th>Context</th></tr></thead><tbody>${sideEffectRows}</tbody></table></div>` : `<p class="result-caption">No top-level side effects were identified.</p>`}
    ${exportedApiRows ? `<div class="table-wrap"><table class="data-table"><thead><tr><th>Exported API</th><th>Kind</th><th>Line</th></tr></thead><tbody>${exportedApiRows}</tbody></table></div>` : `<p class="result-caption">No exports were identified.</p>`}
    ${sinkRows ? `<div class="table-wrap"><table class="data-table"><thead><tr><th>Sink</th><th>Line</th><th>Classification</th><th>Source-to-sink trace</th></tr></thead><tbody>${sinkRows}</tbody></table></div>` : `<p class="result-caption">No dangerous sinks were identified in this target.</p>`}
    <p class="result-caption">Evidence: <a href="/api/artifacts/artifacts/${encodeURIComponent(latest.artifact)}">${escapeHtml(latest.artifact)}</a></p>
  `;
}

function renderTestResult(tests) {
  const result = document.getElementById("test-result");
  const latest = tests.latest;
  const button = document.getElementById("run-tests-btn");
  button.disabled = tests.running;
  button.textContent = tests.running ? "Tests running…" : "Run regression suite";

  if (!latest) {
    result.textContent = tests.running ? "Playwright regression tests are running…" : "No local test run has been recorded yet.";
    document.getElementById("metric-tests").textContent = tests.running ? "Running" : "Not run";
    setBadge(document.getElementById("metric-tests-note"), "Awaiting test result", "neutral");
    return;
  }

  const status = String(latest.status || "unknown");
  document.getElementById("metric-tests").textContent = status.toUpperCase();
  const counts = `${latest.passed ?? "—"} passed · ${latest.failed ?? latest.failedTests?.length ?? 0} failed`;
  setBadge(document.getElementById("metric-tests-note"), counts, status === "passed" ? "delta-ok" : "delta-bad");
  result.innerHTML = `
    <div class="analysis-summary">
      <span class="result-status ${escapeHtml(status)}">${escapeHtml(status.toUpperCase())}</span>
      <span><strong>${escapeHtml(latest.passed ?? "—")}</strong> passed</span>
      <span><strong>${escapeHtml(latest.failed ?? latest.failedTests?.length ?? 0)}</strong> failed</span>
      <span><strong>${escapeHtml(latest.skipped ?? "—")}</strong> skipped</span>
      <span>${escapeHtml(formatTimestamp(latest.finishedAt || latest.timestamp))}</span>
    </div>
    ${latest.error || latest.stderr ? `<pre class="error-output">${escapeHtml(latest.error || latest.stderr)}</pre>` : ""}
    ${latest.command ? `<p class="result-caption">Command: <code>${escapeHtml(latest.command)}</code></p>` : ""}
    ${latest.source ? `<p class="result-caption">${escapeHtml(latest.source)}</p>` : ""}
  `;
}

function renderSupplyChainTargets(targets) {
  const select = document.getElementById("supply-chain-target");
  const previous = select.value;
  const availableTargets = Array.isArray(targets) ? targets : [];
  select.innerHTML = availableTargets.length
    ? availableTargets.map((target) =>
        `<option value="${escapeHtml(target.path)}">${escapeHtml(target.name)}</option>`
      ).join("")
    : `<option value="">No projects with a manifest and lockfile</option>`;
  if (availableTargets.some((target) => target.path === previous)) select.value = previous;
}

function renderSupplyChain(supplyChain, running = false, error = null) {
  const details = document.getElementById("supply-chain-details");
  const statusLabel = document.getElementById("supply-chain-status");
  const runButton = document.getElementById("run-supply-chain-btn");
  const targetSelect = document.getElementById("supply-chain-target");
  const snapshot = JSON.stringify({
    supplyChain: supplyChain ?? null,
    running,
    error: error ?? null,
    selectedTarget: targetSelect.value
  });
  if (snapshot === lastSupplyChainSnapshot) return;

  runButton.disabled = running || !targetSelect.value;
  runButton.textContent = running ? "Pipeline running…" : "Run pipeline";
  if (!supplyChain) {
    details.className = "supply-chain-details empty-state";
    const selectedProject = targetSelect.selectedOptions[0]?.textContent || "the selected project";
    details.textContent = error
      ? `Pipeline run failed: ${error}`
      : running
        ? `Running the four-tier pipeline against ${selectedProject}.`
        : "No supply-chain pipeline results have been generated.";
    statusLabel.textContent = error ? "Pipeline failed" : running ? "Pipeline running" : "Not run";
    lastSupplyChainSnapshot = snapshot;
    return;
  }

  const { stage1, stage2, stage3, stage4, finalReport } = supplyChain;
  const statusTone = (status) => {
    if (status === "COMPLETED" || status === "AUDITED" || status === "UNCHANGED") return "delta-ok";
    if (status === "BLOCKED" || status === "ERROR" || status === "INCOMPLETE" ||
        status === "RISK_FOUND" || status === "COMPLETED_WITH_FINDINGS" ||
        status.endsWith("_FAILED") || status.endsWith("_ERROR") || status.endsWith("_TIMED_OUT")) return "delta-bad";
    if (status === "SKIPPED" || status === "BASELINE_NOT_CONFIGURED") return "delta-warn";
    return "";
  };
  const stageStatus = (stage) => String(stage?.status || "NOT_REPORTED");
  const findings = (stage1?.findings || []).map((finding) => `
    <tr>
      <td>${escapeHtml(finding.code || "Finding")}</td>
      <td>${escapeHtml(finding.package || "—")}</td>
      <td>${escapeHtml(finding.severity || "—")}</td>
    </tr>
  `).join("");
  const registryPackages = stage2?.results || [];
  const registryResults = registryPackages.map((result) => `
    <tr>
      <td>${escapeHtml(result.package || "—")}</td>
      <td>${escapeHtml(result.risk || "—")}</td>
      <td>${escapeHtml(result.status || "—")}</td>
      <td>${escapeHtml((result.flags || []).join(", ") || result.error || "—")}</td>
    </tr>
  `).join("");
  const checkedPackageCount = stage2?.checkedPackages ?? registryPackages.length;
  const riskCounts = ["HIGH", "MEDIUM", "LOW", "UNKNOWN"].map((risk) => ({
    risk,
    count: registryPackages.filter((result) => result.risk === risk).length
  }));
  const registryStatuses = [...new Set(registryPackages.map((result) => result.status).filter(Boolean))]
    .map((status) => `${status}: ${registryPackages.filter((result) => result.status === status).length}`);
  const installRuns = stage3?.results || [];
  const installExplanation = (result) => {
    const explanations = {
      PREPARATION_FAILED: "Container preparation failed before lifecycle execution.",
      PREPARATION_TIMED_OUT: "Container preparation exceeded its time limit.",
      PRE_EXEC_QUARANTINED: "Install stopped by pre-execution screening.",
      SKIPPED: "Install skipped because the pipeline did not reach lifecycle execution.",
      LIFECYCLE_QUARANTINED: "Lifecycle hooks were quarantined before execution.",
      LIFECYCLE_FAILED: "A lifecycle hook exited unsuccessfully.",
      LIFECYCLE_TIMED_OUT: "Lifecycle execution exceeded its time limit.",
      SANDBOX_ERROR: "The install sandbox could not complete."
    };
    const detail = result.preparation?.stderr ||
      result.preparation?.error ||
      result.lifecycleExecution?.stderr ||
      result.error;
    return detail
      ? String(detail).trim().split(/\r?\n/)[0]
      : explanations[result.status] || "No failure detail was recorded.";
  };
  const failedInstall = installRuns.find((result) => result.status !== "COMPLETED");
  const installSummary = stage3?.status === "SKIPPED"
    ? stage3.reason || "Skipped because an earlier tier could not produce dependency data."
    : failedInstall
      ? installExplanation(failedInstall)
      : installRuns.length
        ? `${installRuns.length} isolated install run(s) completed.`
        : "No isolated install run was recorded.";
  const installResults = installRuns.map((result) => `
    <tr>
      <td>${escapeHtml(result.project || "Project install")}</td>
      <td>${escapeHtml(result.status || "Status not reported")}</td>
      <td>${escapeHtml(result.durationMs == null ? "Not recorded" : `${result.durationMs} ms`)}</td>
      <td>${escapeHtml(result.preExec?.findings?.length ?? result.lifecycleHookInspection?.findings?.length ?? 0)}</td>
      <td>${escapeHtml(result.status === "COMPLETED" ? "Install completed." : installExplanation(result))}</td>
    </tr>
  `).join("");
  const summary = finalReport?.summary || stage4?.summary || {};
  const metricLabels = {
    dependencyCount: "Declared dependencies",
    registryPackagesChecked: "Registry packages",
    highRiskLockFindings: "High-risk lock findings",
    highRiskRegistryPackages: "High-risk registry packages",
    unknownRegistryPackages: "Unknown-risk packages",
    addedDependencies: "Added dependencies",
    declaredDependenciesInInstall: "Declared in install",
    failedSandboxRuns: "Failed sandbox runs"
  };
  const summaryEntries = Object.entries(summary).map(([key, value]) => ({
    label: metricLabels[key] || key.replace(/([A-Z])/g, " $1").replace(/^./, (letter) => letter.toUpperCase()),
    value
  }));
  const summaryRows = summaryEntries.map(({ label, value }) => `
    <div><dt>${escapeHtml(label)}</dt><dd>${escapeHtml(value)}</dd></div>
  `).join("");
  const preExecFindings = (supplyChain.preExec?.findings || [])
    .map((finding) => finding.code)
    .filter(Boolean);
  const stageStates = finalReport?.stages || stage4?.stages || {};
  const policy = stage4?.policy;
  const pipelineStatus = finalReport?.status || stage4?.status || "NOT_REPORTED";
  const runId = finalReport?.runId || stage4?.runId || stage1?.runId || "";
  const dependencyDiff = stage1?.dependencyDiff;
  const evidenceFiles = finalReport?.evidenceFiles || stage4?.evidenceFiles || [];
  const tier1Details = `
    <p class="result-caption">Pre-exec screening: ${escapeHtml(supplyChain.preExec?.status || "Not reported")} · ${escapeHtml(preExecFindings.length)} finding(s)${preExecFindings.length ? ` · ${escapeHtml(preExecFindings.join(", "))}` : ""}</p>
    ${dependencyDiff ? `<p class="result-caption">Baseline comparison: ${escapeHtml(dependencyDiff.status)} · ${escapeHtml(dependencyDiff.added?.length || 0)} added · ${escapeHtml(dependencyDiff.removed?.length || 0)} removed · ${escapeHtml(dependencyDiff.changed?.length || 0)} changed</p>` : ""}
    ${findings ? `<div class="table-wrap"><table class="data-table"><thead><tr><th>Finding</th><th>Package</th><th>Severity</th></tr></thead><tbody>${findings}</tbody></table></div>` : `<p class="result-caption">${escapeHtml(stage1?.error || "No manifest or lockfile findings.")}</p>`}
  `;
  const tier2Details = registryResults
    ? `<div class="table-wrap"><table class="data-table"><thead><tr><th>Package</th><th>Risk</th><th>Status</th><th>Signals</th></tr></thead><tbody>${registryResults}</tbody></table></div>`
    : `<p class="result-caption">${escapeHtml(stage2?.reason || "No registry package results reported.")}</p>`;
  const tier3Details = installResults
    ? `<div class="table-wrap"><table class="data-table"><thead><tr><th>Project</th><th>Result</th><th>Duration</th><th>Findings</th><th>Explanation</th></tr></thead><tbody>${installResults}</tbody></table></div>`
    : `<p class="result-caption">${escapeHtml(installSummary)}</p>`;
  const tier4Details = `
    ${summaryRows ? `<dl class="pipeline-summary">${summaryRows}</dl>` : `<p class="result-caption">No policy summary reported.</p>`}
    ${policy ? `<p class="result-caption">High-risk blocking: ${escapeHtml(policy.blockOnHighRisk)} · New dependencies allowed: ${escapeHtml(policy.allowNewDependencies)} · Changes allowed: ${escapeHtml(policy.allowDependencyChanges)}</p>` : ""}
    <p class="result-caption">Stage outcomes: ${escapeHtml(Object.entries(stageStates).map(([name, value]) => `${name}: ${value}`).join(" · ") || "Not reported")}</p>
    ${evidenceFiles.length ? `<details data-dropdown-id="supply-chain-tier-4-evidence" class="pipeline-evidence-disclosure"><summary>Evidence files (${escapeHtml(evidenceFiles.length)})</summary><ul>${evidenceFiles.map((file) => `<li><code>${escapeHtml(file)}</code></li>`).join("")}</ul></details>` : `<p class="result-caption">No evidence files reported.</p>`}
  `;
  const renderTierCard = ({ title, status, summaryText, metrics, detailsHtml, detailsLabel = "Details", detailsId, dropdownId }) => `
    <article class="pipeline-tier">
      <header class="pipeline-tier-header">
        <h3>${escapeHtml(title)}</h3>
        <span class="pipeline-tier-badge ${statusTone(status)}">${escapeHtml(status)}</span>
      </header>
      <p class="pipeline-tier-summary">${escapeHtml(summaryText)}</p>
      <div class="pipeline-tier-metrics">${metrics.map(({ label, value }) => `
        <div><strong>${escapeHtml(value)}</strong><span>${escapeHtml(label)}</span></div>
      `).join("")}</div>
      <details${detailsId ? ` id="${escapeHtml(detailsId)}"` : ""} data-dropdown-id="${escapeHtml(dropdownId)}" class="pipeline-disclosure">
        <summary>${escapeHtml(detailsLabel)}</summary>
        <div class="pipeline-tier-details">${detailsHtml}</div>
      </details>
    </article>
  `;
  const tier1Status = stageStatus(stage1);
  const tier2Status = stageStatus(stage2);
  const tier3Status = stageStatus(stage3);
  const tier4Status = stageStatus(stage4 || finalReport);

  statusLabel.textContent = error
    ? "Pipeline failed"
    : running ? "Pipeline running" : `${pipelineStatus}${runId ? ` · ${runId}` : ""}`;
  details.className = "supply-chain-details";
  details.innerHTML = `
    ${error ? `<p class="pipeline-error">Latest run failed: ${escapeHtml(error)}. Showing the most recent completed tier report.</p>` : ""}
    <p class="result-caption">Project: ${escapeHtml(finalReport?.project || stage4?.project || stage1?.projectName || "—")} · Pipeline decision: <strong>${escapeHtml(pipelineStatus)}</strong>${runId ? ` · Run ${escapeHtml(runId)}` : ""}${finalReport?.completedAt ? ` · ${escapeHtml(formatTimestamp(finalReport.completedAt))}` : ""}</p>
    <div class="pipeline-stage-grid">
      ${renderTierCard({
        title: "Tier 1 · Manifest and lockfile audit",
        status: tier1Status,
        summaryText: stage1?.error || `${stage1?.totalDependencies ?? 0} declared dependencies · ${stage1?.dependencyGraph?.length ?? 0} resolved packages · ${(stage1?.findings || []).length} audit findings`,
        metrics: [
          { label: "Declared", value: stage1?.totalDependencies ?? 0 },
          { label: "Resolved", value: stage1?.dependencyGraph?.length ?? 0 },
          { label: "Findings", value: (stage1?.findings || []).length }
        ],
        detailsHtml: tier1Details,
        dropdownId: "supply-chain-tier-1"
      })}
      ${renderTierCard({
        title: "Tier 2 · Registry and maintainer risk",
        status: tier2Status,
        summaryText: `${riskCounts.map(({ risk, count }) => `${risk} ${count}`).join(" · ")} · ${registryStatuses.join(" · ") || stage2?.reason || "No package statuses reported."}`,
        metrics: [
          { label: "Checked", value: checkedPackageCount },
          ...riskCounts.map(({ risk, count }) => ({ label: risk, value: count }))
        ],
        detailsHtml: tier2Details,
        detailsLabel: `View checked packages (${registryPackages.length})`,
        detailsId: "tier2-package-details",
        dropdownId: "supply-chain-tier-2"
      })}
      ${renderTierCard({
        title: "Tier 3 · Isolated lifecycle install",
        status: tier3Status,
        summaryText: installSummary,
        metrics: [
          { label: "Declared", value: stage3?.declaredDependencyCount ?? stage1?.totalDependencies ?? 0 },
          { label: "Install runs", value: installRuns.length },
          { label: "Failures", value: installRuns.filter((result) => result.status !== "COMPLETED").length }
        ],
        detailsHtml: tier3Details,
        dropdownId: "supply-chain-tier-3"
      })}
      ${renderTierCard({
        title: "Tier 4 · Policy decision and evidence",
        status: tier4Status,
        summaryText: `${summary.highRiskLockFindings || 0} high-risk lock findings · ${summary.highRiskRegistryPackages || 0} high-risk packages · ${summary.failedSandboxRuns || 0} failed installs`,
        metrics: [
          { label: "Declared dependencies", value: summary.dependencyCount ?? 0 },
          { label: "Registry packages", value: summary.registryPackagesChecked ?? 0 },
          { label: "Declared in install", value: summary.declaredDependenciesInInstall ?? 0 },
          { label: "Failed sandbox runs", value: summary.failedSandboxRuns ?? 0 }
        ],
        detailsHtml: tier4Details,
        dropdownId: "supply-chain-tier-4"
      })}
    </div>
  `;
  restoreOpenDropdowns(details);
  lastSupplyChainSnapshot = snapshot;
}

function renderTelemetry(telemetry) {
  const details = document.getElementById("telemetry-details");
  const timestamp = document.getElementById("telemetry-timestamp");
  const snapshot = JSON.stringify(telemetry ?? null);
  if (snapshot === lastTelemetrySnapshot) return;

  if (!telemetry) {
    details.className = "telemetry-details empty-state";
    details.textContent = "No dynamic telemetry artifact has been generated.";
    timestamp.textContent = "Not generated";
    document.getElementById("metric-telemetry").textContent = "Not run";
    setBadge(document.getElementById("metric-telemetry-note"), "No telemetry artifact", "neutral");
    lastTelemetrySnapshot = snapshot;
    return;
  }

  const exitCode = telemetry.exit_code ?? telemetry.exitCode;
  const status = telemetry.runtime_status || telemetry.status || `Exit code ${exitCode ?? "unknown"}`;
  const monitorEvents = Array.isArray(telemetry.monitorEvents) ? telemetry.monitorEvents : [];
  const canaryHits = monitorEvents.filter((event) =>
    event.type === "canary-hit" ||
    event.kind?.startsWith("canary") ||
    event.type === "canary-openat"
  );
  const eBpfEvents = telemetry.eBpfTelemetry?.events || [];
  const canaryEbpfHits = eBpfEvents.filter((event) =>
    event === "canary-openat" || event.type === "canary-openat"
  );
  const networkEgress = Array.isArray(telemetry.network_egress)
    ? telemetry.network_egress
    : monitorEvents.filter((event) => event.type === "outbound-network-attempt");
  const syscallTrace = Array.isArray(telemetry.syscall_trace)
    ? telemetry.syscall_trace
    : eBpfEvents;
  const canaryEvidence = Array.isArray(telemetry.canary_evidence)
    ? telemetry.canary_evidence
    : [
        ...canaryHits,
        ...canaryEbpfHits.map((event) => typeof event === "string" ? { type: event } : event)
      ];
  const describeEvents = (events, field) => events.length
    ? events.map((event) => {
        if (typeof event === "string") return event;
        if (field === "canary") return event.path || event.key || event.type || event.kind || JSON.stringify(event);
        return event.syscall || event.type || event.kind || JSON.stringify(event);
      }).join(", ")
    : "None observed";
  const canaryCount = Number.isInteger(telemetry.canary_hits)
    ? telemetry.canary_hits
    : canaryEvidence.length;
  const networkDomains = [...new Set(networkEgress.map((event) => {
    const destination = typeof event === "string"
      ? event
      : event && typeof event === "object"
        ? event.destination || event.host || event.hostname || ""
        : "";
    if (!destination) return event && typeof event === "object" && event.package ? "registry check" : "";
    try {
      return new URL(destination.includes("://") ? destination : `https://${destination}`).hostname;
    } catch (error) {
      return destination.split(/[/:]/)[0];
    }
  }).filter(Boolean))];
  const networkEntries = networkEgress.map((event) => {
    if (typeof event === "string") return event;
    if (!event || typeof event !== "object") return "Unknown destination";
    return [
      event.destination || event.host || event.hostname || "Unknown destination",
      event.port ? `port ${event.port}` : "",
      event.package ? `package ${event.package}` : "",
      event.api || "",
      event.status || ""
    ].filter(Boolean).join(" · ");
  });
  const updated = telemetry.updated || telemetry.updatedAt || telemetry.timestamp;
  details.className = "telemetry-details";
  details.innerHTML = `
    <dl class="telemetry-grid">
      <div><dt>Target</dt><dd>${telemetry.target ? `${escapeHtml(formatTargetLabel(telemetry.target))} · ${escapeHtml(telemetry.target)}` : "—"}</dd></div>
      <div><dt>Runtime status</dt><dd>${escapeHtml(status)}</dd></div>
      <div><dt>Exit code</dt><dd>${escapeHtml(exitCode ?? "—")}</dd></div>
      <div><dt>Updated</dt><dd>${escapeHtml(formatTimestamp(updated))}</dd></div>
      <div><dt>Network egress</dt><dd>
        <div class="egress-summary">
          <strong>${escapeHtml(networkEgress.length)} attempt${networkEgress.length === 1 ? "" : "s"}</strong>
          <span>${escapeHtml(networkDomains.length ? networkDomains.join(", ") : "No destination observed")}</span>
          ${networkEntries.length ? `<details id="network-egress-details" data-dropdown-id="telemetry-network-egress" class="telemetry-disclosure"><summary>View egress entries (${escapeHtml(networkEntries.length)})</summary><ul>${networkEntries.map((entry) => `<li>${escapeHtml(entry)}</li>`).join("")}</ul></details>` : ""}
          ${telemetry.network_egress_status ? `<small>${escapeHtml(telemetry.network_egress_status)}</small>` : ""}
        </div>
      </dd></div>
      <div><dt>Syscall trace</dt><dd>${escapeHtml(describeEvents(syscallTrace, "syscall"))}${telemetry.syscall_trace_status && telemetry.syscall_trace_status !== "AVAILABLE" ? ` · collector ${escapeHtml(telemetry.syscall_trace_status)}` : ""}</dd></div>
      <div><dt>Canary hits</dt><dd>${escapeHtml(canaryCount)}</dd></div>
      <div><dt>Canary evidence</dt><dd>${escapeHtml(describeEvents(canaryEvidence, "canary"))}</dd></div>
    </dl>
  `;
  restoreOpenDropdowns(details);
  timestamp.textContent = formatTimestamp(updated);
  document.getElementById("metric-telemetry").textContent = status;
  setBadge(
    document.getElementById("metric-telemetry-note"),
    `Exit code ${exitCode ?? "unknown"}`,
    exitCode === 0 ? "delta-ok" : "delta-warn"
  );
  lastTelemetrySnapshot = snapshot;
}

function renderArtifacts(artifacts) {
  const container = document.getElementById("artifact-list");
  artifactRecords = Array.isArray(artifacts) ? artifacts : [];
  const dateInput = document.getElementById("artifact-date");
  if (!dateInput.value) dateInput.value = localDateKey(new Date());
  const date = dateInput.value;
  const dailyArtifacts = artifactRecords.filter((artifact) => artifactDateKey(artifact.modifiedAt) === date);
  document.getElementById("artifact-count").textContent =
    `${dailyArtifacts.length} of ${artifactRecords.length} file${artifactRecords.length === 1 ? "" : "s"} · ${date}`;
  if (!artifactRecords.length) {
    container.innerHTML = `<div class="empty-state">No artifacts found in artifacts/, telemetry_artifacts/, or test-results/.</div>`;
    return;
  }
  if (!dailyArtifacts.length) {
    container.innerHTML = `<div class="empty-state">No artifacts found for ${escapeHtml(date)}. Choose another date to browse older files.</div>`;
    return;
  }
  container.innerHTML = `
    <table class="data-table">
      <thead><tr><th>Artifact</th><th>Source</th><th>Updated</th><th>Size</th><th></th></tr></thead>
      <tbody>${dailyArtifacts.map((artifact) => `
        <tr>
          <td><strong>${escapeHtml(artifact.name)}</strong></td>
          <td>${escapeHtml(artifact.directory)}</td>
          <td>${escapeHtml(formatTimestamp(artifact.modifiedAt))}</td>
          <td>${escapeHtml(artifact.size < 1024 ? `${artifact.size} B` : `${(artifact.size / 1024).toFixed(1)} KB`)}</td>
          <td><a class="download-link" href="${escapeHtml(artifact.url)}" download>Download</a></td>
        </tr>
      `).join("")}</tbody>
    </table>
  `;
}

async function refreshDashboard() {
  if (refreshInProgress) return;
  refreshInProgress = true;
  const syncLabel = document.getElementById("sync-label");
  try {
    const dashboard = await fetchDashboard();
    renderWorkflow(dashboard.workflow, dashboard.tests.latest);
    renderAstTargets(dashboard.ast.targets);
    renderAstResult(dashboard.ast);
    renderTestResult(dashboard.tests);
    renderTelemetry(dashboard.telemetry);
    renderSupplyChainTargets(dashboard.supplyChainTargets);
    renderSupplyChain(dashboard.supplyChain, dashboard.supplyChainRunning, dashboard.supplyChainError);
    renderArtifacts(dashboard.artifacts);
    syncLabel.textContent = `Synced ${formatTimestamp(dashboard.updatedAt)}`;
    syncLabel.classList.remove("sync-error");
  } catch (error) {
    syncLabel.textContent = `Sync failed: ${error.message}`;
    syncLabel.classList.add("sync-error");
  } finally {
    refreshInProgress = false;
  }
}

document.getElementById("ast-target").addEventListener("change", updateAstTargetKind);

document.getElementById("ast-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = document.getElementById("ast-run-btn");
  const result = document.getElementById("ast-result");
  button.disabled = true;
  button.textContent = "Analyzing…";
  result.textContent = "Running the repository AST parser…";
  try {
    await runAstAnalysis(document.getElementById("ast-target").value);
    await refreshDashboard();
  } catch (error) {
    result.textContent = `AST analysis failed: ${error.message}`;
  } finally {
    button.disabled = false;
    button.textContent = "Run AST analysis";
  }
});

document.getElementById("sandbox-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = document.getElementById("sandbox-run-btn");
  const result = document.getElementById("sandbox-result");
  button.disabled = true;
  button.textContent = "Running…";
  result.textContent = "Executing the target in a bounded child process…";
  try {
    const report = await runSandboxTarget(document.getElementById("sandbox-target").value);
    const artifactName = report.artifact.split("/").pop();
    document.getElementById("sandbox-run-status").textContent =
      `${report.status} · ${formatTimestamp(report.finishedAt)}`;
    const canaryHits = (report.monitorEvents || []).filter((event) =>
      event.type === "canary-hit" ||
      event.type === "canary-openat" ||
      event.kind?.startsWith("canary")
    );
    const canaryEbpfHits = (report.eBpfTelemetry?.events || []).filter((event) =>
      event === "canary-openat" || event.type === "canary-openat"
    );
    result.innerHTML = `
      <div class="analysis-summary">
        <span class="result-status ${escapeHtml(report.status.toLowerCase())}">${escapeHtml(report.status)}</span>
        <span><strong>${escapeHtml(report.exitCode ?? "—")}</strong> exit code</span>
        <span><strong>${escapeHtml(report.durationMs)}</strong> ms</span>
      </div>
      <p class="result-caption">Target: ${escapeHtml(formatTargetLabel(report.target))} · ${escapeHtml(report.target)}</p>
      <p class="result-caption">${escapeHtml(report.securityEnforcement?.networkPolicy || "")}</p>
      <p class="result-caption">Capability drift: ${escapeHtml(report.capabilityDrift?.status || "Not reported")} · expected: ${escapeHtml(report.capabilityDrift?.expected?.join(", ") || "none")} · observed: ${escapeHtml(report.capabilityDrift?.observed?.join(", ") || "none")}</p>
      <p class="result-caption">eBPF collection: ${escapeHtml(report.eBpfTelemetry?.status || "Not reported")}${report.eBpfTelemetry?.reason ? ` · ${escapeHtml(report.eBpfTelemetry.reason)}` : ""}</p>
      <p class="result-caption">Honey-secret canary hits: ${escapeHtml(canaryHits.length + canaryEbpfHits.length)}${canaryHits.length ? ` · ${escapeHtml(canaryHits.map((event) => event.kind || event.type).join(", "))}` : ""}${canaryEbpfHits.length ? ` · eBPF: ${escapeHtml(canaryEbpfHits.join(", "))}` : ""}</p>
      ${report.runtimeOutputs?.stderr ? `<pre class="error-output">${escapeHtml(report.runtimeOutputs.stderr)}</pre>` : ""}
      ${report.runtimeOutputs?.stdout ? `<pre class="error-output">${escapeHtml(report.runtimeOutputs.stdout)}</pre>` : ""}
      <p class="result-caption">Evidence: <a href="/api/artifacts/artifacts/${encodeURIComponent(artifactName)}">${escapeHtml(report.artifact)}</a></p>
    `;
    await refreshDashboard();
  } catch (error) {
    result.textContent = `Sandbox execution failed: ${error.message}`;
    await refreshDashboard();
  } finally {
    button.disabled = false;
    button.textContent = "Run in sandbox";
  }
});

document.getElementById("run-supply-chain-btn").addEventListener("click", async () => {
  const button = document.getElementById("run-supply-chain-btn");
  const details = document.getElementById("supply-chain-details");
  const status = document.getElementById("supply-chain-status");
  const project = document.getElementById("supply-chain-target").value;
  if (!project) return;

  button.disabled = true;
  button.textContent = "Pipeline running…";
  lastSupplyChainSnapshot = undefined;
  status.textContent = `Running ${project}…`;
  details.className = "supply-chain-details";
  details.textContent = `Running the four-tier supply-chain pipeline against ${project}. Tier reports will refresh when it finishes.`;
  try {
    await runSupplyChain(project);
    document.getElementById("artifact-date").value = localDateKey(new Date());
    await refreshDashboard();
  } catch (error) {
    await refreshDashboard();
    if (!details.textContent.includes(error.message)) {
      status.textContent = "Pipeline failed";
      details.className = "supply-chain-details";
      details.textContent = `Pipeline run failed: ${error.message}`;
    }
  } finally {
    button.disabled = false;
    button.textContent = "Run pipeline";
  }
});

document.getElementById("run-tests-btn").addEventListener("click", async () => {
  const button = document.getElementById("run-tests-btn");
  button.disabled = true;
  button.textContent = "Tests running…";
  document.getElementById("test-result").textContent = "Running the configured Playwright regression suite…";
  try {
    await runRegressionSuite();
    await refreshDashboard();
  } catch (error) {
    document.getElementById("test-result").textContent = `Test run could not complete: ${error.message}`;
  } finally {
    button.disabled = false;
    button.textContent = "Run regression suite";
  }
});

document.getElementById("refresh-btn").addEventListener("click", refreshDashboard);

document.querySelectorAll(".nav-item").forEach((item) => {
  item.addEventListener("click", () => {
    document.querySelectorAll(".nav-item").forEach((navItem) => {
      navItem.classList.remove("active");
      navItem.removeAttribute("aria-current");
    });
    item.classList.add("active");
    item.setAttribute("aria-current", "page");
  });
});

const artifactDateInput = document.getElementById("artifact-date");
const artifactTodayButton = document.getElementById("artifact-today");
artifactDateInput.value = localDateKey(new Date());
artifactDateInput.addEventListener("change", () => renderArtifacts(artifactRecords));
artifactTodayButton.addEventListener("click", () => {
  artifactDateInput.value = localDateKey(new Date());
  renderArtifacts(artifactRecords);
});

refreshDashboard();
window.setInterval(refreshDashboard, 10_000);
