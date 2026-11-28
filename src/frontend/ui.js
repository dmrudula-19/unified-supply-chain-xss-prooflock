import { fetchDashboard, runAstAnalysis, runRegressionSuite, runSandboxTarget } from "./api.js";

let refreshInProgress = false;
let artifactRecords = [];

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
  const sandboxTargets = targets.filter((target) => target.endsWith(".js"));
  const selected = select.value;
  const sandboxSelected = sandboxSelect.value;
  select.innerHTML = targets.length
    ? targets.map((target) => `<option value="${escapeHtml(target)}">${escapeHtml(target)}</option>`).join("")
    : `<option value="">No JavaScript or TypeScript targets found</option>`;
  sandboxSelect.innerHTML = sandboxTargets.length
    ? sandboxTargets.map((target) => `<option value="${escapeHtml(target)}">${escapeHtml(target)}</option>`).join("")
    : `<option value="">No JavaScript sandbox targets found</option>`;
  if (targets.includes(selected)) select.value = selected;
  if (sandboxTargets.includes(sandboxSelected)) sandboxSelect.value = sandboxSelected;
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
    `${latest.target || "AST analysis"} · ${formatTimestamp(latest.timestamp)}`;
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
  result.innerHTML = `
    <div class="analysis-summary">
      <span><strong>${escapeHtml(summary.totalSources)}</strong> sources</span>
      <span><strong>${escapeHtml(summary.totalSinks)}</strong> sinks</span>
      <span><strong>${escapeHtml(summary.potentialFlows)}</strong> potential flows</span>
    </div>
    <p class="result-caption">${escapeHtml(latest.status)} · ${escapeHtml(latest.target || "")}</p>
    <p class="result-caption">${escapeHtml(summary.confirmedReachable || 0)} confirmed · ${escapeHtml(summary.potentiallyReachable || 0)} potential · ${escapeHtml(summary.unreachable || 0)} unreachable</p>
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

function renderTelemetry(telemetry) {
  const details = document.getElementById("telemetry-details");
  const timestamp = document.getElementById("telemetry-timestamp");
  if (!telemetry) {
    details.className = "telemetry-details empty-state";
    details.textContent = "No dynamic telemetry artifact has been generated.";
    timestamp.textContent = "Not generated";
    document.getElementById("metric-telemetry").textContent = "Not run";
    setBadge(document.getElementById("metric-telemetry-note"), "No telemetry artifact", "neutral");
    return;
  }

  const status = telemetry.status || `Exit code ${telemetry.exit_code ?? "unknown"}`;
  details.className = "telemetry-details";
  details.innerHTML = `
    <dl class="telemetry-grid">
      <div><dt>Target</dt><dd>${escapeHtml(telemetry.target || "—")}</dd></div>
      <div><dt>Runtime status</dt><dd>${escapeHtml(status)}</dd></div>
      <div><dt>Exit code</dt><dd>${escapeHtml(telemetry.exit_code ?? "—")}</dd></div>
      <div><dt>Updated</dt><dd>${escapeHtml(formatTimestamp(telemetry.updatedAt || telemetry.timestamp))}</dd></div>
      <div><dt>Network egress</dt><dd>${escapeHtml(telemetry.security_enforcement?.network_egress_status || "Not reported")}</dd></div>
      <div><dt>Syscall trace</dt><dd>${escapeHtml(telemetry.security_enforcement?.syscall_trace || "Not reported")}</dd></div>
    </dl>
  `;
  timestamp.textContent = formatTimestamp(telemetry.updatedAt || telemetry.timestamp);
  document.getElementById("metric-telemetry").textContent = status;
  setBadge(
    document.getElementById("metric-telemetry-note"),
    telemetry.exit_code === 0 ? "Exit code 0" : `Exit code ${telemetry.exit_code ?? "unknown"}`,
    telemetry.exit_code === 0 ? "delta-ok" : "delta-warn"
  );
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
    result.innerHTML = `
      <div class="analysis-summary">
        <span class="result-status ${escapeHtml(report.status.toLowerCase())}">${escapeHtml(report.status)}</span>
        <span><strong>${escapeHtml(report.exitCode ?? "—")}</strong> exit code</span>
        <span><strong>${escapeHtml(report.durationMs)}</strong> ms</span>
      </div>
      <p class="result-caption">Target: ${escapeHtml(report.target)}</p>
      <p class="result-caption">${escapeHtml(report.securityEnforcement?.networkPolicy || "")}</p>
      ${report.runtimeOutputs?.stderr ? `<pre class="error-output">${escapeHtml(report.runtimeOutputs.stderr)}</pre>` : ""}
      ${report.runtimeOutputs?.stdout ? `<pre class="error-output">${escapeHtml(report.runtimeOutputs.stdout)}</pre>` : ""}
      <p class="result-caption">Evidence: <a href="/api/artifacts/artifacts/${encodeURIComponent(artifactName)}">${escapeHtml(report.artifact)}</a></p>
    `;
    await refreshDashboard();
  } catch (error) {
    result.textContent = `Sandbox execution failed: ${error.message}`;
  } finally {
    button.disabled = false;
    button.textContent = "Run in sandbox";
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
