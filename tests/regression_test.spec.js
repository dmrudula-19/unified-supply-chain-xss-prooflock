const { test, expect } = require('@playwright/test');
const fs = require('fs');
const path = require('path');

test.describe('ProofLock Benign Input Regression Suite', () => {
    const rawData = fs.readFileSync(path.join(__dirname, 'benign_regression.json'), 'utf-8');
    const { regression_cases } = JSON.parse(rawData);

    regression_cases.forEach(({ id, category, input, expected }) => {
        test(`[${id}] Should preserve safe input: ${category}`, async ({ request, page }) => {
            const baseUrl = process.env.PROOFLOCK_BASE_URL || 'http://127.0.0.1:3000';
            const response = await request.post(`${baseUrl}/api/vulnerable-sink`, {
                data: { payload: input, sourceContext: 'REGRESSION_TEST' }
            });

            expect(response.ok()).toBeTruthy();
            const jsonResponse = await response.json();
            expect(jsonResponse.status).toBe(expected);
            expect(jsonResponse.sanitized).not.toContain('<');
            expect(jsonResponse.sanitized).not.toContain('>');
            const expectedSanitized = input
                .replaceAll('&', '&amp;')
                .replaceAll('<', '&lt;')
                .replaceAll('>', '&gt;')
                .replaceAll('"', '&quot;')
                .replaceAll("'", '&#39;');
            expect(jsonResponse.sanitized).toBe(expectedSanitized);

            const renderedText = await page.evaluate((sanitized) => {
                const container = document.createElement('div');
                container.innerHTML = sanitized;
                return container.textContent;
            }, jsonResponse.sanitized);
            expect(renderedText).toBe(input);
        });
    });
});