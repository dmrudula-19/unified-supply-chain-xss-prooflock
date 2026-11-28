const { chromium } = require("playwright");
const fs = require("fs");
const http = require("http");
const path = require("path");
const { analyzeSource, correlateRuntimeEvidence } = require("../ast-engine/Parser.js");
const { generateRemediationPatch } = require("../engine/patch_generator.js");

const ROOT = path.resolve(__dirname, "../..");
const EVIDENCE_DIR = path.join(ROOT, "telemetry_artifacts");
const VULNERABLE_SCRIPT = [
  'const message = new URLSearchParams(location.search).get("message") || "";',
  'const output = document.getElementById("output");',
  "output.innerHTML = message;"
].join("\n");

async function startTestbed() {
  let currentScript = VULNERABLE_SCRIPT;
  const server = http.createServer((request, response) => {
    const url = new URL(request.url, "http://127.0.0.1");
    if (url.pathname === "/app.js") {
      response.writeHead(200, {
        "Cache-Control": "no-store",
        "Content-Type": "application/javascript; charset=utf-8"
      });
      response.end(currentScript);
      return;
    }
    response.writeHead(200, {
      "Cache-Control": "no-store",
      "Content-Type": "text/html; charset=utf-8"
    });
    response.end('<!doctype html><html><body><main id="output"></main><script src="/app.js"></script></body></html>');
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

function closeServer(server) {
  return new Promise((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
    if (typeof server.closeAllConnections === "function") {
      server.closeAllConnections();
    }
  });
}

async function runProofLockVerification(options = {}) {
  const startedAt = new Date();
  const exploit = '<img src=x onerror="window.__prooflockExecuted=true">';
  const benignText = "Plain text with **markdown** and & entities";
  const unsafeStatement = "output.innerHTML = message;";
  const runId = `${Date.now()}`;
  const evidencePath = options.evidencePath || path.join(EVIDENCE_DIR, "proof_evidence_record.json");
  const beforeAnalysis = analyzeSource(VULNERABLE_SCRIPT, {
    filePath: "stage4-local-testbed/app.js"
  });
  const staticFinding = beforeAnalysis.findings.find((finding) => finding.name === "innerHTML");
  const evidenceRecord = {
    runId,
    timestamp: startedAt.toISOString(),
    stage: "Phase 4 - Dynamic XSS Verification",
    scope: "Loopback-only testbed",
    testVector: exploit,
    ast: { before: beforeAnalysis },
    exploitReplay: {},
    runtimeEvidence: [],
    consoleEvents: [],
    networkEvents: [],
    snapshots: {},
    benignRegressionPassed: false,
    status: "FAILED"
  };
  let testbed;
  let browser;
  try {
    if (!staticFinding) {
      throw new Error("Static analysis did not find the vulnerable innerHTML flow.");
    }
    testbed = await startTestbed();
    browser = await chromium.launch({ headless: true });
    const page = await browser.newPage();

    await page.addInitScript(() => {
      const descriptor = Object.getOwnPropertyDescriptor(Element.prototype, "innerHTML");
      if (!descriptor || typeof descriptor.set !== "function") {
        throw new Error("Could not instrument the browser innerHTML sink.");
      }
      window.__prooflockRuntimeSinks = [];
      Object.defineProperty(Element.prototype, "innerHTML", {
        configurable: descriptor.configurable,
        enumerable: descriptor.enumerable,
        get: descriptor.get,
        set(value) {
          const frame = String(new Error().stack || "")
            .split("\n")
            .find((line) => line.includes("/app.js:"));
          const location = frame && frame.match(/app\.js:(\d+):(\d+)/);
          const sourceValues = [...new URLSearchParams(window.location.search).values()];
          window.__prooflockRuntimeSinks.push({
            sink: "innerHTML",
            line: location ? Number(location[1]) : null,
            column: location ? Number(location[2]) : null,
            executed: true,
            taintedValueObserved: sourceValues.some((source) =>
              source.length > 0 && String(value).includes(source)
            )
          });
          descriptor.set.call(this, value);
        }
      });
    });

    page.on("console", (message) => {
      evidenceRecord.consoleEvents.push({ type: message.type(), text: message.text() });
    });
    page.on("pageerror", (error) => {
      evidenceRecord.consoleEvents.push({ type: "pageerror", text: error.message });
    });
    page.on("request", (request) => {
      evidenceRecord.networkEvents.push({
        event: "request",
        method: request.method(),
        url: request.url(),
        postData: request.postData()
      });
    });
    page.on("response", (response) => {
      evidenceRecord.networkEvents.push({
        event: "response",
        status: response.status(),
        url: response.url()
      });
    });

    const exploitUrl = `${testbed.baseUrl}/?message=${encodeURIComponent(exploit)}`;
    await page.goto(exploitUrl);
    await page.waitForFunction(() => window.__prooflockExecuted === true, null, { timeout: 5000 });
    const baselineMarkupRendered = await page.locator("#output img").count() > 0;
    const baselineExecuted = await page.evaluate(() => Boolean(window.__prooflockExecuted));
    const rawRuntimeEvidence = await page.evaluate(() => window.__prooflockRuntimeSinks || []);
    const correlated = correlateRuntimeEvidence(beforeAnalysis, rawRuntimeEvidence);
    const confirmedFinding = correlated.findings.find((finding) =>
      finding.findingId === staticFinding.findingId
    );
    evidenceRecord.runtimeEvidence = confirmedFinding ? confirmedFinding.runtimeEvidence : [];
    evidenceRecord.ast.before = correlated;
    evidenceRecord.snapshots.before = await page.locator("#output").innerHTML();

    const patch = generateRemediationPatch("DOM_REFLECTED_SINK", unsafeStatement);
    const fixedScript = VULNERABLE_SCRIPT.replace(unsafeStatement, patch.patch);
    if (fixedScript === VULNERABLE_SCRIPT) {
      throw new Error("The remediation patch did not modify the vulnerable script.");
    }
    const afterAnalysis = analyzeSource(fixedScript, {
      filePath: "stage4-local-testbed/app.fixed.js"
    });
    testbed.setScript(fixedScript);
    await page.goto(exploitUrl);
    const fixedMarkupCount = await page.locator("#output img").count();
    const fixedExecuted = await page.evaluate(() => Boolean(window.__prooflockExecuted));
    const fixedOutput = await page.locator("#output").textContent();
    evidenceRecord.snapshots.after = await page.locator("#output").innerHTML();
    evidenceRecord.ast.after = afterAnalysis;
    evidenceRecord.remediation = patch;
    evidenceRecord.exploitReplay = {
      baselineMarkupRendered,
      baselineExecuted,
      fixedMarkupRendered: fixedMarkupCount > 0,
      fixedExecuted,
      fixedOutput
    };

    await page.goto(`${testbed.baseUrl}/?message=${encodeURIComponent(benignText)}`);
    const benignPreserved = await page.locator("#output").textContent() === benignText;
    evidenceRecord.benignRegressionPassed = benignPreserved;
    const verified = staticFinding.classification === "Potentially Reachable" &&
      confirmedFinding?.classification === "Confirmed Reachable" &&
      baselineMarkupRendered && baselineExecuted &&
      fixedMarkupCount === 0 && !fixedExecuted && fixedOutput === exploit &&
      afterAnalysis.summary.potentialFlows === 0 && benignPreserved;
    evidenceRecord.status = verified ? "VERIFIED_FIX" : "FAILED";
    if (!verified) {
      throw new Error("Static, runtime, remediation, or benign-regression verification failed.");
    }
  } catch (error) {
    evidenceRecord.error = error.message;
    throw error;
  } finally {
    try {
      if (browser) await browser.close();
    } finally {
      try {
        if (testbed) await closeServer(testbed.server);
      } finally {
        evidenceRecord.completedAt = new Date().toISOString();
        evidenceRecord.durationMs = Date.parse(evidenceRecord.completedAt) - startedAt.getTime();
        fs.mkdirSync(path.dirname(evidencePath), { recursive: true });
        fs.writeFileSync(evidencePath, `${JSON.stringify(evidenceRecord, null, 2)}\n`);
      }
    }
  }
  return evidenceRecord;
}

if (require.main === module) {
  runProofLockVerification().then((evidenceRecord) => {
    console.log(JSON.stringify(evidenceRecord, null, 2));
    if (evidenceRecord.status !== "VERIFIED_FIX") process.exitCode = 1;
  }).catch((error) => {
    console.error(error);
    process.exitCode = 1;
  });
}

module.exports = { runProofLockVerification };