const { test, expect } = require("@playwright/test");
const fs = require("node:fs");
const path = require("node:path");
const { createXssTestbed } = require("./testbed/xss_testbed.js");

const EVIDENCE_DIR = path.join(__dirname, "..", "telemetry_artifacts");
let testbed;
let baseUrl;

test.beforeAll(async () => {
  testbed = createXssTestbed();
  baseUrl = await testbed.start();
});

test.afterAll(async () => {
  if (testbed) await testbed.close();
});

function createPayload(vector) {
  return `<img src=x onerror="window.__prooflockExecuted='${vector}'">`;
}

function captureBrowserEvents(page, evidence) {
  page.on("console", (message) => {
    evidence.consoleEvents.push({ type: message.type(), text: message.text() });
  });
  page.on("pageerror", (error) => {
    evidence.consoleEvents.push({ type: "pageerror", text: error.message });
  });
  page.on("request", (request) => {
    evidence.networkEvents.push({
      event: "request",
      method: request.method(),
      url: request.url(),
      postData: request.postData()
    });
  });
  page.on("response", (response) => {
    evidence.networkEvents.push({
      event: "response",
      status: response.status(),
      url: response.url()
    });
  });
}

async function replay(page, vector, route, payload, setup) {
  const runId = `${Date.now()}-${vector}`;
  const evidence = {
    runId,
    vector,
    target: `${baseUrl}${route}`,
    startedAt: new Date().toISOString(),
    payload,
    consoleEvents: [],
    networkEvents: [],
    domSnapshot: null,
    exploitExecuted: false,
    status: "FAILED"
  };
  captureBrowserEvents(page, evidence);

  try {
    if (setup) await setup(page, payload);
    await page.goto(`${baseUrl}${route}`);
    await expect.poll(() =>
      page.evaluate(() => window.__prooflockExecuted || null)
    ).toBe(vector);
    evidence.exploitExecuted = true;
    evidence.domSnapshot = await page.locator("#output").innerHTML();
    const screenshot = `xss_replay_${runId}.png`;
    fs.mkdirSync(EVIDENCE_DIR, { recursive: true });
    await page.screenshot({ path: path.join(EVIDENCE_DIR, screenshot), fullPage: true });
    evidence.screenshot = screenshot;
    evidence.status = "VERIFIED_XSS";
  } catch (error) {
    evidence.error = error.message;
    throw error;
  } finally {
    evidence.completedAt = new Date().toISOString();
    fs.mkdirSync(EVIDENCE_DIR, { recursive: true });
    fs.writeFileSync(
      path.join(EVIDENCE_DIR, `xss_replay_${runId}.json`),
      `${JSON.stringify(evidence, null, 2)}\n`
    );
  }
}

test("replays a reflected XSS payload on the loopback testbed", async ({ page }) => {
  const payload = createPayload("reflected");
  await replay(
    page,
    "reflected",
    `/reflected?message=${encodeURIComponent(payload)}`,
    payload
  );
});

test("replays a stored XSS payload after a loopback persistence round trip", async ({ page }) => {
  const payload = createPayload("stored");
  await replay(page, "stored", "/stored", payload, async (browserPage, message) => {
    await browserPage.goto(baseUrl);
    const status = await browserPage.evaluate(async (storedMessage) => {
      const response = await fetch("/stored", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ message: storedMessage })
      });
      return response.status;
    }, message);
    expect(status).toBe(201);
  });
});

test("replays a DOM XSS payload from URL parameters on the loopback testbed", async ({ page }) => {
  const payload = createPayload("dom");
  await replay(
    page,
    "dom",
    `/dom?message=${encodeURIComponent(payload)}`,
    payload
  );
});
