// src/engine/sandbox_runner.js
const { spawn } = require("child_process");
const { runProjectInstallSandbox } = require("./install_sandbox.js");

function runSandboxScript(targetPath, options = {}) {
    const timeoutMs = Number.isInteger(options.timeoutMs)
        ? Math.min(Math.max(options.timeoutMs, 100), 30000)
        : 5000;
    const startedAt = new Date();
    let stdout = "";
    let stderr = "";
    let timedOut = false;

    return new Promise((resolve) => {
        const child = spawn(process.execPath, [targetPath], {
            cwd: options.cwd || process.cwd(),
            env: {
                ...process.env,
                NODE_ENV: "sandbox-isolation",
                NO_PROXY: "*"
            },
            stdio: ["ignore", "pipe", "pipe"],
            timeout: timeoutMs
        });

        child.stdout.on("data", (chunk) => {
            stdout = `${stdout}${chunk.toString()}`.slice(-100000);
        });
        child.stderr.on("data", (chunk) => {
            stderr = `${stderr}${chunk.toString()}`.slice(-100000);
        });

        child.once("error", (error) => {
            const finishedAt = new Date();
            resolve({
                target: options.relativeTarget || targetPath,
                mode: "isolated-child-process",
                status: "EXECUTION_ERROR",
                exitCode: null,
                timedOut: false,
                startedAt: startedAt.toISOString(),
                finishedAt: finishedAt.toISOString(),
                durationMs: finishedAt.getTime() - startedAt.getTime(),
                runtimeOutputs: {
                    stdout: stdout.trim(),
                    stderr: stderr.trim() || error.message
                },
                securityEnforcement: {
                    networkPolicy: "Application-level isolation only; no OS/container network enforcement",
                    processTimeoutMs: timeoutMs
                }
            });
        });

        child.once("close", (exitCode, signal) => {
            timedOut = signal === "SIGTERM";
            const finishedAt = new Date();
            const status = timedOut
                ? "TIMED_OUT"
                : exitCode === 0 ? "COMPLETED" : "RUNTIME_ERROR";

            resolve({
                target: options.relativeTarget || targetPath,
                mode: "isolated-child-process",
                status,
                exitCode,
                timedOut,
                signal,
                startedAt: startedAt.toISOString(),
                finishedAt: finishedAt.toISOString(),
                durationMs: finishedAt.getTime() - startedAt.getTime(),
                runtimeOutputs: {
                    stdout: stdout.trim(),
                    stderr: stderr.trim()
                },
                securityEnforcement: {
                    networkPolicy: "Application-level isolation only; no OS/container network enforcement",
                    processTimeoutMs: timeoutMs
                }
            });
        });
    });
}

module.exports = {
    runSandboxScript,
    runSandboxTest: runProjectInstallSandbox,
    runProjectInstallSandbox
};