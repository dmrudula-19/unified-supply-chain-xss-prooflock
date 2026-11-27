const { test, expect } = require("@playwright/test");
const { summarize } = require("../src/benchmark/run_benchmarks.js");

test("calculates benchmark rates from explicit denominators", () => {
  const results = [
    {
      expectedVulnerable: true,
      scannerDetected: true,
      fixAttempted: true,
      fixVerified: true,
      benignRegression: { passed: true },
      elapsedMs: 8
    },
    {
      expectedVulnerable: true,
      scannerDetected: true,
      fixAttempted: true,
      fixVerified: false,
      benignRegression: { passed: false },
      elapsedMs: 12
    },
    {
      expectedVulnerable: false,
      scannerDetected: false,
      fixAttempted: false,
      fixVerified: true,
      benignRegression: { passed: true },
      elapsedMs: 5
    }
  ];

  const metrics = summarize(results, "prooflock-closed-loop");
  expect(metrics.verifiedFixRate).toBe(0.5);
  expect(metrics.falseFixRate).toBe(0.5);
  expect(metrics.functionalRegressionRate).toBeCloseTo(1 / 3);
  expect(metrics.elapsedMs).toBe(25);
  expect(metrics.scannerDetectionRate).toBe(1);
  expect(metrics.scannerFalsePositives).toBe(0);
});

test("scanner-only metrics do not report fix rates", () => {
  const metrics = summarize([
    {
      expectedVulnerable: true,
      scannerDetected: true,
      fixAttempted: false,
      fixVerified: null,
      elapsedMs: 2
    }
  ], "scanner-only");

  expect(metrics.scannerDetectionRate).toBe(1);
  expect(metrics.verifiedFixRate).toBeNull();
  expect(metrics.falseFixRate).toBeNull();
  expect(metrics.functionalRegressionRate).toBeNull();
});
