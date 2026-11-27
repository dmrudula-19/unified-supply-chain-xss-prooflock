const { test, expect } = require('@playwright/test');
const http = require('http');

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
  return { server, baseUrl: `http://127.0.0.1:${server.address().port}` };
}

test.describe('ProofLock Phase 4 Dynamic Verification', () => {
  let testbed;

  test.beforeAll(async () => {
    testbed = await startTestbed();
  });

  test.afterAll(async () => {
    await new Promise((resolve) => testbed.server.close(resolve));
  });

  test('blocks a DOM XSS payload with textContent remediation', async ({ page }) => {
    const payload = '<img src=x onerror="window.__prooflockExecuted=true">';
    await page.goto(`${testbed.baseUrl}/?message=${encodeURIComponent(payload)}`);
    await page.waitForTimeout(100);

    expect(await page.locator("#output img").count()).toBe(1);
    expect(await page.evaluate(() => Boolean(window.__prooflockExecuted))).toBe(true);

    await page.evaluate(() => {
      window.__prooflockExecuted = false;
      const output = document.getElementById("output");
      output.innerHTML = "";
      output.textContent = new URLSearchParams(location.search).get("message") || "";
    });
    await page.waitForTimeout(100);

    expect(await page.locator("#output img").count()).toBe(0);
    expect(await page.evaluate(() => Boolean(window.__prooflockExecuted))).toBe(false);
    await expect(page.locator("#output")).toHaveText(payload);
  });

  test('preserves benign text after remediation', async ({ page }) => {
    const payload = "Plain text with **markdown** and & entities";
    await page.goto(`${testbed.baseUrl}/?message=${encodeURIComponent(payload)}`);
    await page.evaluate(() => {
      document.getElementById("output").textContent =
        new URLSearchParams(location.search).get("message") || "";
    });
    await expect(page.locator("#output")).toHaveText(payload);
  });
});