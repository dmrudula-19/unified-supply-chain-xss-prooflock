const { test, expect } = require("@playwright/test");
const http = require("http");
const fs = require("fs");
const os = require("os");
const path = require("path");
const {
  analyzeFile,
  analyzeSource,
  correlateRuntimeEvidence
} = require("../src/ast-engine/Parser.js");
const { generateRemediationPatch } = require("../src/engine/patch_generator.js");

const VULNERABLE_APP = path.join(__dirname, "testbed", "reflected_app.js");
const EVIDENCE_DIR = path.join(__dirname, "..", "telemetry_artifacts");

test("remediation generator changes a direct HTML sink to a text sink", () => {
  const snippet = 'document.getElementById("output").innerHTML = message;';
  const recommendation = generateRemediationPatch("DOM_REFLECTED_SINK", snippet);

  expect(recommendation.patch).toBe('document.getElementById("output").textContent = message;');
  expect(recommendation.recommendation).toContain("rendered as text");
});

test("script-injection remediation uses the same text-only DOM mutation", () => {
  const recommendation = generateRemediationPatch(
    "SCRIPT_INJECT_VECTOR",
    "output.innerHTML = untrusted;"
  );

  expect(recommendation.patch).toBe("output.textContent = untrusted;");
});

test("remediation generator disables a direct inline event-handler assignment", () => {
  const recommendation = generateRemediationPatch(
    "UNSANITIZED_ATTRIBUTE",
    "image.onerror = handler;"
  );

  expect(recommendation.patch).toBe("image.onerror = null;");
});

test("remediation generator rejects unsupported snippets instead of returning a fallback", () => {
  expect(() => generateRemediationPatch("DOM_REFLECTED_SINK", "output.textContent = message;"))
    .toThrow("DOM_REFLECTED_SINK patches require a direct innerHTML assignment.");
  expect(() => generateRemediationPatch("UNKNOWN", "output.innerHTML = message;"))
    .toThrow("Unsupported vulnerability type: UNKNOWN");
});

function startTestbed(getScript) {
  const server = http.createServer((request, response) => {
    const requestUrl = new URL(request.url, "http://127.0.0.1");
    if (requestUrl.pathname === "/app.js") {
      response.writeHead(200, {
        "Content-Type": "application/javascript; charset=utf-8",
        "Cache-Control": "no-store"
      });
      response.end(getScript());
      return;
    }

    if (requestUrl.pathname === "/") {
      response.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      response.end(`<!doctype html>
        <html lang="en">
          <head><meta charset="utf-8"><title>ProofLock local testbed</title></head>
          <body><main id="output"></main><script src="/app.js"></script></body>
        </html>`);
      return;
    }

    response.writeHead(404);
    response.end("Not found");
  });

  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      resolve({ server, baseUrl: `http://127.0.0.1:${address.port}` });
    });
  });
}

function closeTestbed(server) {
  return new Promise((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
    if (typeof server.closeAllConnections === "function") {
      server.closeAllConnections();
    }
  });
}

test("AST finding is replayed, patched, and verified in a local testbed", async ({ page }) => {
  const runId = `${Date.now()}`;
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "prooflock-closed-loop-"));
  const vulnerableSource = fs.readFileSync(VULNERABLE_APP, "utf8");
  const evidence = {
    runId,
    startedAt: new Date().toISOString(),
    scope: "Loopback-only testbed; harmless HTML marker; no script execution",
    case: "reflected DOM flow",
    ast: {},
    replay: {},
    remediation: {},
    regression: {},
    consoleEvents: [],
    networkEvents: [],
    snapshots: {},
    status: "failed"
  };
  let server;
  let servedScript = vulnerableSource;

  await page.addInitScript(() => {
    const descriptor = Object.getOwnPropertyDescriptor(Element.prototype, "innerHTML");
    if (!descriptor || typeof descriptor.set !== "function") return;
    window.__prooflockRuntimeSinks = [];
    Object.defineProperty(Element.prototype, "innerHTML", {
      configurable: descriptor.configurable,
      enumerable: descriptor.enumerable,
      get: descriptor.get,
      set(value) {
        const frame = String(new Error().stack || "")
          .split("\n")
          .find((line) => line.includes("/app.js:"));
        const lineMatch = frame && frame.match(/app\.js:(\d+):(\d+)/);
        const sourceValues = [...new URLSearchParams(window.location.search).values()];
        window.__prooflockRuntimeSinks.push({
          sink: "innerHTML",
          line: lineMatch ? Number(lineMatch[1]) : null,
          column: lineMatch ? Number(lineMatch[2]) : null,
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
    evidence.consoleEvents.push({ type: message.type(), text: message.text() });
  });
  page.on("pageerror", (error) => {
    evidence.consoleEvents.push({ type: "pageerror", text: error.message });
  });
  page.on("request", (request) => {
    evidence.networkEvents.push({ type: "request", method: request.method(), url: request.url() });
  });
  page.on("response", (response) => {
    evidence.networkEvents.push({ type: "response", status: response.status(), url: response.url() });
  });

  try {
    const beforeAnalysis = analyzeFile(VULNERABLE_APP);
    evidence.ast.before = beforeAnalysis;
    expect(beforeAnalysis.summary.potentialFlows).toBeGreaterThan(0);

    const testbed = await startTestbed(() => servedScript);
    server = testbed.server;
    const marker = "<strong>ProofLock harmless marker</strong>";
    const markerUrl = `${testbed.baseUrl}/?${new URLSearchParams({ message: marker })}`;

    await page.goto(markerUrl);
    await expect(page.locator("#output strong")).toHaveText("ProofLock harmless marker");
    const runtimeObservations = await page.evaluate(() => window.__prooflockRuntimeSinks || []);
    const correlatedAnalysis = correlateRuntimeEvidence(beforeAnalysis, runtimeObservations);
    evidence.ast.before = correlatedAnalysis;
    evidence.runtimeCorrelation = runtimeObservations;
    expect(correlatedAnalysis.findings[0].classification).toBe("Confirmed Reachable");
    evidence.replay.before = {
      markerRenderedAsMarkup: true,
      domSnapshot: await page.locator("#output").innerHTML()
    };
    const beforeScreenshot = `closed_loop_${runId}_before.png`;
    await page.screenshot({ path: path.join(EVIDENCE_DIR, beforeScreenshot), fullPage: true });
    evidence.snapshots.before = beforeScreenshot;

    const unsafeStatement = "output.innerHTML = message;";
    const recommendation = generateRemediationPatch("DOM_REFLECTED_SINK", unsafeStatement);
    const fixedSource = vulnerableSource.replace(unsafeStatement, recommendation.patch);
    expect(fixedSource).not.toBe(vulnerableSource);
    evidence.remediation = recommendation;

    const fixedSourcePath = path.join(tempDir, "reflected_app_fixed.js");
    fs.writeFileSync(fixedSourcePath, fixedSource);
    const afterAnalysis = analyzeFile(fixedSourcePath);
    evidence.ast.after = afterAnalysis;
    expect(afterAnalysis.summary.potentialFlows).toBe(0);

    servedScript = fixedSource;
    await page.goto(markerUrl);
    await expect(page.locator("#output strong")).toHaveCount(0);
    await expect(page.locator("#output")).toHaveText(marker);
    evidence.replay.after = {
      markerRenderedAsMarkup: false,
      textContent: await page.locator("#output").textContent()
    };
    const afterScreenshot = `closed_loop_${runId}_after.png`;
    await page.screenshot({ path: path.join(EVIDENCE_DIR, afterScreenshot), fullPage: true });
    evidence.snapshots.after = afterScreenshot;

    const benignText = "Plain text with **markdown** and & entities";
    await page.goto(`${testbed.baseUrl}/?${new URLSearchParams({ message: benignText })}`);
    await expect(page.locator("#output")).toHaveText(benignText);
    evidence.regression = { status: "passed", input: benignText, outputPreserved: true };
    evidence.status = "passed";
  } catch (error) {
    evidence.error = error.message;
    throw error;
  } finally {
    evidence.completedAt = new Date().toISOString();
    fs.mkdirSync(EVIDENCE_DIR, { recursive: true });
    fs.writeFileSync(
      path.join(EVIDENCE_DIR, `closed_loop_${runId}.json`),
      JSON.stringify(evidence, null, 2)
    );
    if (server) await closeTestbed(server);
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});

test("replaces a tainted insertAdjacentHTML call and verifies text rendering in Playwright", async ({ page }) => {
  const vulnerableSource = `
    const output = document.getElementById("output");
    const message = new URLSearchParams(location.search).get("message") || "";
    output.insertAdjacentHTML("beforeend", message);
  `;
  const unsafeStatement = 'output.insertAdjacentHTML("beforeend", message);';
  const beforeAnalysis = analyzeSource(vulnerableSource);
  expect(beforeAnalysis.findings.some((finding) => finding.name === "insertAdjacentHTML()")).toBe(true);

  const recommendation = generateRemediationPatch("DOM_INSERTION_SINK", unsafeStatement);
  expect(recommendation.patch).toBe('output.insertAdjacentText("beforeend", message);');
  const fixedSource = vulnerableSource.replace(unsafeStatement, recommendation.patch);
  expect(analyzeSource(fixedSource).summary.potentialFlows).toBe(0);

  let server;
  try {
    const testbed = await startTestbed(() => fixedSource);
    server = testbed.server;
    const marker = "<strong>text-only marker</strong>";
    await page.goto(`${testbed.baseUrl}/?${new URLSearchParams({ message: marker })}`);
    await expect(page.locator("#output")).toHaveText(marker);
    await expect(page.locator("#output strong")).toHaveCount(0);
  } finally {
    if (server) await closeTestbed(server);
  }
});
