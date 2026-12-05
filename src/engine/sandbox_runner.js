// src/engine/sandbox_runner.js
const { spawn } = require("child_process");
const fs = require("node:fs");
const path = require("node:path");
const { parseMonitorEvents, runProjectInstallSandbox } = require("./install_sandbox.js");
const { compareCapabilities, expectedCapabilities } = require("./capability_drift.js");
const { createEbpfCollector } = require("./ebpf_collector.js");
const { createDynamicTelemetryRecord } = require("./dynamic_telemetry.js");

function runSandboxScript(targetPath, options = {}) {
    const timeoutMs = Number.isInteger(options.timeoutMs)
        ? Math.min(Math.max(options.timeoutMs, 100), 30000)
        : 5000;
    const startedAt = new Date();
    let stdout = "";
    let stderr = "";
    const source = fs.readFileSync(targetPath, "utf8");
    const staticCapabilities = expectedCapabilities(source);
    const monitorPath = path.join(__dirname, "install_monitor.cjs").replace(/\\/g, "/");
    const nodeOptions = [
        process.env.NODE_OPTIONS,
        `--require="${monitorPath}"`
    ].filter(Boolean).join(" ");

    return new Promise((resolve) => {
        const child = spawn(process.execPath, [targetPath], {
            cwd: options.cwd || process.cwd(),
            env: {
                ...process.env,
                NODE_ENV: "sandbox-isolation",
                NO_PROXY: "*",
                PROOFLOCK_EXPECTED_CAPABILITIES: JSON.stringify(staticCapabilities.expected),
                PROOFLOCK_BLOCK_CAPABILITY_DRIFT: "true",
                PROOFLOCK_MONITOR_FILES: "true",
                PROOFLOCK_CANARY_MODE: "true",
                PROOFLOCK_CANARY_AWS_KEY: "PROOFLOCK_CANARY_AWS_VALUE_7F91",
                NPM_TOKEN: "PROOFLOCK_CANARY_NPM_TOKEN_4C82",
                NODE_OPTIONS: nodeOptions
            },
            stdio: ["ignore", "pipe", "pipe"],
            timeout: timeoutMs
        });
        let collector = null;
        let settled = false;

        child.once("spawn", () => {
            collector = createEbpfCollector({ pid: child.pid });
        });

        child.stdout.on("data", (chunk) => {
            stdout = `${stdout}${chunk.toString()}`.slice(-100000);
        });
        child.stderr.on("data", (chunk) => {
            stderr = `${stderr}${chunk.toString()}`.slice(-100000);
        });

        const finish = async (exitCode, signal, spawnError) => {
            if (settled) return;
            settled = true;
            const ebpf = collector
                ? await collector.stop()
                : {
                    status: "UNAVAILABLE",
                    reason: "Target process did not start.",
                    events: []
                };
            const monitorEvents = parseMonitorEvents(stderr);
            const ebpfEvents = ebpf.events.map((type) => ({ type }));
            const capabilityDrift = compareCapabilities(
                staticCapabilities.expected,
                [...monitorEvents, ...ebpfEvents],
                ebpf.status
            );
            const finishedAt = new Date();
            const timedOut = signal === "SIGTERM";
            const status = spawnError
                ? "EXECUTION_ERROR"
                : timedOut
                ? "TIMED_OUT"
                : exitCode === 0 ? "COMPLETED" : "RUNTIME_ERROR";

            const cwd = options.cwd || process.cwd();
            const target = options.relativeTarget ||
                path.relative(cwd, targetPath).split(path.sep).join("/");
            resolve(createDynamicTelemetryRecord({
                target,
                mode: "bounded-child-process",
                status,
                exitCode,
                runtime_status: status === "COMPLETED" ? "COMPLETED" : "FAILED",
                timedOut,
                signal,
                startedAt: startedAt.toISOString(),
                finishedAt: finishedAt.toISOString(),
                durationMs: finishedAt.getTime() - startedAt.getTime(),
                runtimeOutputs: {
                    stdout: stdout.trim(),
                    stderr: stderr.trim() || spawnError?.message || ""
                },
                expectedCapabilities: staticCapabilities,
                monitorEvents,
                capabilityDrift,
                eBpfTelemetry: ebpf,
                syscall_trace_status: ebpf.status,
                securityEnforcement: {
                    networkPolicy: "No OS/container network enforcement for this child-process runner",
                    processTimeoutMs: timeoutMs
                }
            }));
        };

        child.once("error", (error) => { finish(null, null, error); });
        child.once("close", (exitCode, signal) => { finish(exitCode, signal, null); });
    });
}

module.exports = {
    runSandboxScript,
    runSandboxTest: runProjectInstallSandbox,
    runProjectInstallSandbox
};