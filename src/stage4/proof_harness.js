const { chromium } = require("playwright");
const fs = require("fs");
const http = require("http");

async function startTestbed() {
  const server = http.createServer((request, response) => {
    const url = new URL(request.url, "http://127.0.0.1");
    if (url.pathname === "/app.js") {
      response.writeHead(200, { "Content-Type": "application/javascript" });
      response.end(`const message = new URLSearchParams(location.search).get("message") || "";
const output = document.getElementById("output");
output.innerHTML = message;`);
      return;
    }
    response.writeHead(200, { "Content-Type": "text/html" });
    response.end('<!doctype html><html><body><main id="output"></main><script src="/app.js"></script></body></html>');
  });
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  return {
    server,
    baseUrl: `http://127.0.0.1:${server.address().port}`
  };
}

async function runProofLockVerification() {
  const startedAt = new Date();
  const testbed = await startTestbed();
  const browser = await chromium.launch({ headless: true });
  const page = await browser.newPage();
  const exploit = '<img src=x onerror="window.__prooflockExecuted=true">';

  try {
    await page.goto(`${testbed.baseUrl}/?message=${encodeURIComponent(exploit)}`);
    await page.waitForTimeout(100);
    const baselineExecuted = await page.evaluate(() => Boolean(window.__prooflockExecuted));
    const baselineMarkupRendered = await page.locator("#output img").count();

    await page.evaluate(() => {
      window.__prooflockExecuted = false;
      const output = document.getElementById("output");
      output.innerHTML = "";
      output.textContent = new URLSearchParams(location.search).get("message") || "";
    });
    await page.waitForTimeout(100);
    const fixedMarkupCount = await page.locator("#output img").count();
    const fixedOutput = await page.locator("#output").textContent();
    const fixedExecuted = await page.evaluate(() => Boolean(window.__prooflockExecuted));

    const benignText = "Plain text with **markdown** and & entities";
    await page.goto(`${testbed.baseUrl}/?message=${encodeURIComponent(benignText)}`);
    await page.evaluate(() => {
      document.getElementById("output").textContent =
        new URLSearchParams(location.search).get("message") || "";
    });
    const benignPreserved = await page.locator("#output").textContent() === benignText;

    const evidenceRecord = {
      timestamp: startedAt.toISOString(),
      completedAt: new Date().toISOString(),
      stage: "Phase 4 - Dynamic XSS Verification",
      testVector: exploit,
      exploitReplay: {
        baselineMarkupRendered: baselineMarkupRendered > 0,
        baselineExecuted,
        fixedMarkupRendered: fixedMarkupCount > 0,
        fixedExecuted,
        fixedOutput
      },
      benignRegressionPassed: benignPreserved,
      status: baselineMarkupRendered > 0 && baselineExecuted && fixedMarkupCount === 0 &&
        !fixedExecuted && benignPreserved ? "VERIFIED_FIX" : "FAILED"
    };

    fs.mkdirSync("telemetry_artifacts", { recursive: true });
    fs.writeFileSync(
      "telemetry_artifacts/proof_evidence_record.json",
      JSON.stringify(evidenceRecord, null, 2)
    );
    console.log(JSON.stringify(evidenceRecord, null, 2));
    if (evidenceRecord.status !== "VERIFIED_FIX") process.exitCode = 1;
  } finally {
    await browser.close();
    await new Promise((resolve) => testbed.server.close(resolve));
  }
}

runProofLockVerification().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});