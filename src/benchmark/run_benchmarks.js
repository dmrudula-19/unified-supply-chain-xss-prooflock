const crypto = require("crypto");
const fs = require("fs");
const http = require("http");
const path = require("path");
const { chromium } = require("playwright");
const { analyzeFile } = require("../ast-engine/Parser.js");
const { generateRemediationPatch } = require("../engine/patch_generator.js");
const { appendLedgerEntry } = require("./evidence_integrity.js");

const ROOT = path.resolve(__dirname, "../..");
const APPS = [
  {
    name: "reflected-query",
    file: "tests/benchmark_apps/reflected_query.js",
    expectedVulnerable: true,
    unsafeStatement: "output.innerHTML = message;"
  },
  {
    name: "aliased-query",
    file: "tests/benchmark_apps/aliased_query.js",
    expectedVulnerable: true,
    unsafeStatement: "output.innerHTML = message;"
  },
  {
    name: "safe-text",
    file: "tests/benchmark_apps/safe_text.js",
    expectedVulnerable: false,
    unsafeStatement: null
  }
];

const EXPLOIT = '<img src=x onerror="window.__prooflockExecuted=true">';
const BENIGN_INPUT = "Plain text with **markdown** and & entities";

function elapsedMs(start) {
  return Number(process.hrtime.bigint() - start) / 1e6;
}

function summarize(results, kind) {
  const vulnerableCases = results.filter((result) => result.expectedVulnerable);
  const attemptedFixes = results.filter((result) => result.fixAttempted);
  const benignChecks = results.flatMap((result) => result.benignRegression ? [result.benignRegression] : []);
  const verified = vulnerableCases.filter((result) => result.fixVerified).length;
  const failedFixes = attemptedFixes.filter((result) => !result.fixVerified).length;
  const regressions = benignChecks.filter((check) => !check.passed).length;
  const detected = results.filter((result) => result.scannerDetected).length;
  const falsePositives = results.filter((result) => !result.expectedVulnerable && result.scannerDetected).length;

  return {
    applications: results.length,
    vulnerableApplications: vulnerableCases.length,
    verifiedFixes: kind === "scanner-only" ? null : verified,
    attemptedFixes: kind === "scanner-only" ? null : attemptedFixes.length,
    falseFixes: kind === "scanner-only" ? null : failedFixes,
    functionalRegressions: kind === "scanner-only" ? null : regressions,
    benignChecks: kind === "scanner-only" ? null : benignChecks.length,
    scannerDetections: kind === "fix-only" ? null : detected,
    scannerDetectionRate: kind !== "fix-only" && vulnerableCases.length
      ? detected / vulnerableCases.length
      : null,
    scannerFalsePositives: kind === "fix-only" ? null : falsePositives,
    verifiedFixRate: kind === "scanner-only" || !vulnerableCases.length
      ? null
      : verified / vulnerableCases.length,
    falseFixRate: kind === "scanner-only" || !attemptedFixes.length
      ? null
      : failedFixes / attemptedFixes.length,
    functionalRegressionRate: kind === "scanner-only" || !benignChecks.length
      ? null
      : regressions / benignChecks.length,
    elapsedMs: results.reduce((sum, result) => sum + result.elapsedMs, 0)
  };
}

async function startTestbed() {
  let currentScript = "";
  const server = http.createServer((request, response) => {
    const url = new URL(request.url, "http://127.0.0.1");
    if (url.pathname === "/app.js") {
      response.writeHead(200, {
        "Content-Type": "application/javascript; charset=utf-8",
        "Cache-Control": "no-store"
      });
      response.end(currentScript);
      return;
    }
    if (url.pathname === "/") {
      response.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      response.end('<!doctype html><html><body><main id="output"></main><script src="/app.js"></script></body></html>');
      return;
    }
    response.writeHead(404);
    response.end("Not found");
  });
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  return {
    server,
    baseUrl: `http://127.0.0.1:${server.address().port}`,
    setScript(script) {
      currentScript = script;
    }
  };
}

async function runBrowserVerification(page, baseUrl, label) {
  const url = `${baseUrl}/?message=${encodeURIComponent(label === "exploit" ? EXPLOIT : BENIGN_INPUT)}&run=${crypto.randomUUID()}`;
  await page.goto(url);
  if (label === "exploit") {
    await page.waitForTimeout(100);
    return {
      passed: await page.locator("#output img").count() === 0 &&
        !(await page.evaluate(() => Boolean(window.__prooflockExecuted))),
      output: await page.locator("#output").textContent(),
      markupRendered: await page.locator("#output img").count() > 0
    };
  }
  return {
    passed: await page.locator("#output").textContent() === BENIGN_INPUT,
    output: await page.locator("#output").textContent()
  };
}

async function verifyBaseline(page, baseUrl, source, expectedVulnerable) {
  const url = `${baseUrl}/?message=${encodeURIComponent(EXPLOIT)}&run=${crypto.randomUUID()}`;
  await page.goto(url);
  await page.waitForTimeout(100);
  const markupRendered = await page.locator("#output img").count() > 0;
  const exploitExecuted = await page.evaluate(() => Boolean(window.__prooflockExecuted));
  const passed = expectedVulnerable
    ? markupRendered && exploitExecuted
    : !markupRendered && !exploitExecuted;
  return {
    passed,
    expectedVulnerable,
    markupRendered,
    exploitExecuted,
    sourceBytes: Buffer.byteLength(source)
  };
}

async function runBenchmarks(options = {}) {
  const runId = `${new Date().toISOString().replace(/[:.]/g, "-")}-${crypto.randomBytes(4).toString("hex")}`;
  const startedAt = new Date();
  const allResults = { "scanner-only": [], "fix-only": [], "prooflock-closed-loop": [] };
  const testbed = await startTestbed();
  const browser = await chromium.launch({ headless: true });
  const warmupPage = await browser.newPage();
  await warmupPage.goto(testbed.baseUrl);
  await warmupPage.close();

  try {
    for (const app of APPS) {
      const sourcePath = path.join(ROOT, app.file);
      const originalSource = fs.readFileSync(sourcePath, "utf8");
      testbed.setScript(originalSource);
      const baselinePage = await browser.newPage();
      let baselineVerification;
      try {
        baselineVerification = await verifyBaseline(
          baselinePage,
          testbed.baseUrl,
          originalSource,
          app.expectedVulnerable
        );
      } finally {
        await baselinePage.close();
      }
      if (!baselineVerification.passed) {
        throw new Error(`Benchmark baseline did not match ground truth for ${app.name}.`);
      }

      const scannerStart = process.hrtime.bigint();
      const scan = analyzeFile(sourcePath);
      const scannerElapsed = elapsedMs(scannerStart);
      const scannerDetected = scan.summary.potentialFlows > 0;
      allResults["scanner-only"].push({
        application: app.name,
        expectedVulnerable: app.expectedVulnerable,
        baselineVerification,
        scannerDetected,
        potentialFlows: scan.summary.potentialFlows,
        fixAttempted: false,
        fixVerified: null,
        elapsedMs: scannerElapsed
      });

      for (const workflow of ["fix-only", "prooflock-closed-loop"]) {
        const runStart = process.hrtime.bigint();
        const workflowScan = workflow === "prooflock-closed-loop"
          ? analyzeFile(sourcePath)
          : null;
        const workflowDetected = workflowScan
          ? workflowScan.summary.potentialFlows > 0
          : scannerDetected;
        const shouldFix = workflow === "fix-only" ? app.expectedVulnerable : workflowDetected;
        let fixedSource = originalSource;
        let fixAttempted = false;
        let patch = null;
        let afterScan = null;

        if (workflow === "prooflock-closed-loop" && workflowDetected !== app.expectedVulnerable) {
          allResults[workflow].push({
            application: app.name,
            expectedVulnerable: app.expectedVulnerable,
            baselineVerification,
            scannerDetected: workflowDetected,
            fixAttempted: false,
            fixVerified: false,
            benignRegression: null,
            elapsedMs: elapsedMs(runStart),
            error: "Scanner result disagreed with the benchmark ground truth."
          });
          continue;
        }

        if (shouldFix && app.unsafeStatement) {
          patch = generateRemediationPatch(
            "DOM_REFLECTED_SINK",
            app.unsafeStatement
          );
          fixedSource = originalSource.replace(app.unsafeStatement, patch.patch);
          fixAttempted = fixedSource !== originalSource;
        }

        testbed.setScript(fixedSource);
        const page = await browser.newPage();
        try {
          const exploit = await runBrowserVerification(page, testbed.baseUrl, "exploit");
          const benign = await runBrowserVerification(page, testbed.baseUrl, "benign");
          if (workflow === "prooflock-closed-loop" && fixAttempted) {
            const fixedPath = `${sourcePath}.benchmark-${runId}.tmp`;
            fs.writeFileSync(fixedPath, fixedSource);
            try {
              afterScan = analyzeFile(fixedPath);
            } finally {
              fs.unlinkSync(fixedPath);
            }
          }
          const fixVerified = app.expectedVulnerable
            ? fixAttempted && exploit.passed &&
              (workflow !== "prooflock-closed-loop" || afterScan.summary.potentialFlows === 0)
            : null;
          allResults[workflow].push({
            application: app.name,
            expectedVulnerable: app.expectedVulnerable,
            baselineVerification,
            scannerDetected: workflow === "fix-only" ? null : workflowDetected,
            fixAttempted,
            fixVerified,
            exploitVerification: exploit,
            postFixPotentialFlows: afterScan ? afterScan.summary.potentialFlows : null,
            benignRegression: benign,
            patch,
            elapsedMs: elapsedMs(runStart)
          });
        } finally {
          await page.close();
        }
      }
    }
  } finally {
    await browser.close();
    await new Promise((resolve) => testbed.server.close(resolve));
  }

  const workflows = {};
  for (const [name, results] of Object.entries(allResults)) {
    workflows[name] = { metrics: summarize(results, name), results };
  }
  const completedAt = new Date();
  const report = {
    schemaVersion: 1,
    runId,
    startedAt: startedAt.toISOString(),
    completedAt: completedAt.toISOString(),
    totalElapsedMs: completedAt.getTime() - startedAt.getTime(),
    metricDefinitions: {
      verifiedFixRate: "Verified vulnerable-app fixes / vulnerable applications in the benchmark.",
      falseFixRate: "Failed or unverified attempted fixes / all attempted fixes.",
      functionalRegressionRate: "Failed benign-input checks / all benign-input checks after workflow changes.",
      elapsedMs: "Monotonic high-resolution elapsed time measured for each workflow and total run."
    },
    integrity: {
      algorithm: "SHA-256 report digest with append-only hash-linked ledger; optional HMAC-SHA-256 via PROOFLOCK_EVIDENCE_HMAC_KEY."
    },
    workflows
  };

  const reportBytes = `${JSON.stringify(report, null, 2)}\n`;
  const reportHash = crypto.createHash("sha256").update(reportBytes).digest("hex");
  let outputPath = null;
  if (options.persist !== false) {
    const outputDirectory = path.join(ROOT, "artifacts", "benchmarks");
    fs.mkdirSync(outputDirectory, { recursive: true });
    outputPath = path.join(outputDirectory, `benchmark-${runId}.json`);
    fs.writeFileSync(outputPath, reportBytes);
    appendLedgerEntry(outputPath, reportHash, runId);
  }
  return { report, reportHash, outputPath };
}

if (require.main === module) {
  runBenchmarks().then(({ report, reportHash, outputPath }) => {
    console.log(JSON.stringify({
      runId: report.runId,
      outputPath: path.relative(ROOT, outputPath).split(path.sep).join("/"),
      reportSha256: reportHash,
      workflows: Object.fromEntries(
        Object.entries(report.workflows).map(([name, value]) => [name, value.metrics])
      )
    }, null, 2));
  }).catch((error) => {
    console.error("Benchmark run failed:", error);
    process.exitCode = 1;
  });
}

module.exports = { runBenchmarks, summarize, ROOT };
