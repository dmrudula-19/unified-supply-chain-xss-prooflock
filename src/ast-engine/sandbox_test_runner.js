const fs = require('fs');
const path = require('path');
const { runSandboxScript } = require('../engine/sandbox_runner.js');
const { writeDynamicTelemetryArtifact } = require('../engine/dynamic_telemetry.js');

const ROOT = path.resolve(__dirname, '../..');
const targetArgument = process.argv[2];
const telemetryPath = path.join(ROOT, 'artifacts', 'latest_dynamic_telemetry.json');

if (!targetArgument) {
    console.error('Usage: node src/ast-engine/sandbox_test_runner.js <target-file>');
    process.exit(2);
}

const targetPath = path.resolve(ROOT, targetArgument);
const relativeTarget = path.relative(ROOT, targetPath).split(path.sep).join('/');

async function main() {
    try {
        if (!fs.existsSync(targetPath) || !fs.statSync(targetPath).isFile()) {
            throw new Error(`Target file not found: ${targetArgument}`);
        }

        console.log(`[eBPF Sandbox] Initializing dynamic sandbox for target: ${relativeTarget}`);
        const report = await runSandboxScript(targetPath, {
            cwd: ROOT,
            relativeTarget
        });
        const telemetry = writeDynamicTelemetryArtifact(telemetryPath, report);
        console.log(`[eBPF Sandbox] Process exited with code: ${telemetry.exit_code}`);
        console.log(`[eBPF Sandbox] Telemetry artifact saved to: ${telemetryPath}`);
        if (telemetry.runtime_status === 'FAILED') process.exitCode = telemetry.exit_code;
    } catch (error) {
        writeDynamicTelemetryArtifact(telemetryPath, {
            target: relativeTarget,
            status: 'EXECUTION_ERROR',
            runtime_status: 'FAILED',
            exit_code: 1,
            runtimeOutputs: { stdout: '', stderr: error.message },
            monitorEvents: [],
            eBpfTelemetry: { status: 'UNAVAILABLE', events: [] }
        });
        console.error(`[eBPF Sandbox Error] ${error.message}`);
        process.exitCode = 1;
    }
}

main();