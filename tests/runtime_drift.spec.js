const { test, expect } = require("@playwright/test");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { compareCapabilities, expectedCapabilities } = require("../src/engine/capability_drift.js");
const { createEbpfCollector } = require("../src/engine/ebpf_collector.js");
const { createDynamicTelemetryRecord } = require("../src/engine/dynamic_telemetry.js");
const { runSandboxScript } = require("../src/engine/sandbox_runner.js");

test("derives expected process, filesystem, and network capabilities from AST imports and calls", () => {
  const analysis = expectedCapabilities(`
    const { spawn } = require("node:child_process");
    const fs = require("node:fs");
    spawn("node", []);
    fs.readFileSync("input.txt");
    fetch("https://example.invalid");
  `);

  expect(analysis.expected).toEqual(["filesystem", "network", "process"]);
  expect(analysis.evidence.length).toBeGreaterThanOrEqual(3);
});

test("reports observed capabilities that are absent from static expectations", () => {
  const drift = compareCapabilities(
    ["filesystem"],
    [{ type: "process-spawn-attempt" }, { type: "filesystem-write-attempt" }],
    "UNAVAILABLE"
  );

  expect(drift.status).toBe("DRIFT_DETECTED");
  expect(drift.unexpected).toEqual(["process"]);
  expect(drift.observed).toEqual(["filesystem", "process"]);
});

test("does not claim a clean runtime match when eBPF collection is unavailable", () => {
  const drift = compareCapabilities(["network"], [], "UNAVAILABLE");
  const collector = createEbpfCollector({ platform: "win32", pid: 123 });

  expect(drift.status).toBe("UNVERIFIED");
  expect(collector.status).toBe("UNAVAILABLE");
});

test("creates complete telemetry from the executed target and observed events", () => {
  const record = createDynamicTelemetryRecord({
    target: "tests/fixtures/runtime-target.js",
    status: "RUNTIME_ERROR",
    exitCode: 1,
    monitorEvents: [
      { type: "outbound-network-attempt", api: "fetch", destination: "example.invalid" },
      { type: "canary-hit", kind: "canary-environment-read", key: "PROOFLOCK_CANARY_AWS_KEY" }
    ],
    eBpfTelemetry: { status: "AVAILABLE", events: ["process", "filesystem", "network"] }
  });

  expect(record.target).toBe("tests/fixtures/runtime-target.js");
  expect(record.runtime_status).toBe("FAILED");
  expect(record.exit_code).toBe(1);
  expect(Number.isNaN(Date.parse(record.updated))).toBe(false);
  expect(record.network_egress).toHaveLength(2);
  expect(record.syscall_trace.map((event) => event.syscall)).toEqual(["execve", "openat", "connect"]);
  expect(record.canary_hits).toBe(1);
  expect(record.canary_evidence[0].key).toBe("PROOFLOCK_CANARY_AWS_KEY");
});

test("standalone dynamic runner requires an explicit target instead of choosing a default", () => {
  const root = path.resolve(__dirname, "..");
  const script = path.join(root, "src", "ast-engine", "sandbox_test_runner.js");
  const result = spawnSync(process.execPath, [script], { cwd: root, encoding: "utf8" });

  expect(result.status).toBe(2);
  expect(result.stderr).toContain("Usage:");
});

test("blocks and reports access to a canary environment key", async () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "prooflock-canary-drift-"));
  const target = path.join(directory, "target.js");
  fs.writeFileSync(target, "void process.env.PROOFLOCK_CANARY_AWS_KEY;");
  try {
    const report = await runSandboxScript(target, { cwd: directory });
    expect(report.status).toBe("RUNTIME_ERROR");
    expect(report.target).toBe("target.js");
    expect(report.runtime_status).toBe("FAILED");
    expect(report.exit_code).toBe(1);
    expect(report.updated).toBeTruthy();
    expect(report.canary_hits).toBe(1);
    expect(report.monitorEvents.some((event) =>
      event.type === "canary-hit" && event.kind === "canary-environment-read"
    )).toBe(true);
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
});

test("does not mistake environment copying for a canary read", async () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "prooflock-canary-env-copy-"));
  const target = path.join(directory, "target.js");
  fs.writeFileSync(target, "const childEnvironment = { ...process.env }; process.exitCode = childEnvironment.NODE_ENV ? 0 : 1;");
  try {
    const report = await runSandboxScript(target, { cwd: directory });
    expect(report.status).toBe("COMPLETED");
    expect(report.monitorEvents.some((event) => event.type === "canary-hit")).toBe(false);
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
});

test("blocks a runtime network API that was not expected by the target AST", async () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "prooflock-capability-drift-"));
  const target = path.join(directory, "target.js");
  fs.writeFileSync(
    target,
    'globalThis["fetch"]("http://127.0.0.1:1").catch((error) => console.log(error.code));'
  );
  try {
    const report = await runSandboxScript(target, { cwd: directory });

    expect(report.status).toBe("COMPLETED");
    expect(report.capabilityDrift.status).toBe("DRIFT_DETECTED");
    expect(report.capabilityDrift.unexpected).toContain("network");
    expect(report.monitorEvents.some((event) =>
      event.type === "capability-drift-blocked" && event.capability === "network"
    )).toBe(true);
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
});
