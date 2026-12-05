const { spawn, execFile } = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const semver = require("semver");
const { scanProject } = require("./pre_exec_screener.js");

const ROOT = path.resolve(__dirname, "../..");
const DEFAULT_IMAGE = process.env.PROOFLOCK_SANDBOX_IMAGE || "node:22-bookworm-slim";
const EVENT_PREFIX = "PROOFLOCK_INSTALL_EVENT:";
const MAX_OUTPUT_BYTES = 500000;
const DEFAULT_TIMEOUT_MS = 180000;
const LIFECYCLE_HOOKS = new Set([
  "preinstall", "install", "postinstall", "prepare", "prepublish",
  "preprepare", "postprepare"
]);
const SUSPICIOUS_HOOK_PATTERNS = [
  ["remote-fetch", /\b(?:curl|wget|Invoke-WebRequest|certutil)\b/i],
  ["shell-launch", /(?:^|[\s;&|])(?:sh|bash|dash|powershell|pwsh|cmd(?:\.exe)?)(?:\s|$)/i],
  ["dynamic-evaluation", /\b(?:eval|Function)\s*\(/],
  ["child-process", /\b(?:exec|execSync|execFile|spawn|spawnSync|fork)\s*\(/],
  ["network-api", /\b(?:fetch|https?\.request|net\.connect|Socket\.connect)\b/i],
  ["encoded-execution", /\b(?:atob|fromCharCode)\s*\(|Buffer\.from\s*\([^,]+,\s*["']base64["']\)/i],
  ["sensitive-path", /(?:\.ssh|\/etc\/(?:passwd|shadow)|docker\.sock|authorized_keys)/i]
];

function isolationArgs(network) {
  const uid = typeof process.getuid === "function" ? process.getuid() : 1000;
  const gid = typeof process.getgid === "function" ? process.getgid() : 1000;
  return [
    "--rm",
    "--name", `prooflock-install-${crypto.randomBytes(6).toString("hex")}`,
    "--network", network,
    "--cpus", "1",
    "--memory", "1g",
    "--pids-limit", "64",
    "--cap-drop", "ALL",
    "--security-opt", "no-new-privileges",
    "--read-only",
    "--tmpfs", "/tmp:rw,nosuid,nodev,size=128m",
    "--user", `${uid}:${gid}`
  ];
}

function managerCommands(lockType, workspace, pnpmVersion = "9.15.9") {
  if (lockType === "pnpm") {
    if (!semver.valid(pnpmVersion)) throw new TypeError("pnpmVersion must be an exact semantic version.");
    return {
      prepare: [
        "corepack", `pnpm@${pnpmVersion}`, "install", "--frozen-lockfile",
        "--ignore-scripts", "--reporter=append-only"
      ],
      lifecycle: [
        "corepack", `pnpm@${pnpmVersion}`, "rebuild", "--offline", "--reporter=append-only"
      ]
    };
  }
  if (lockType !== "npm") throw new TypeError("Only npm and pnpm lockfiles can be sandboxed.");
  return {
    prepare: ["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"],
    lifecycle: ["npm", "rebuild", "--offline", "--foreground-scripts", "--no-audit", "--no-fund"]
  };
}

function buildDockerArgs(workspace, monitorPath, lockType, stage, options = {}) {
  const image = options.image || DEFAULT_IMAGE;
  const pnpmVersion = options.pnpmVersion || "9.15.9";
  const commands = managerCommands(lockType, workspace, pnpmVersion);
  const command = stage === "prepare" ? commands.prepare : commands.lifecycle;
  const args = [
    "run",
    ...isolationArgs(stage === "prepare" ? "bridge" : "none"),
    "-v", `${workspace}:/workspace:rw`,
    "-w", "/workspace",
    "-e", "HOME=/tmp",
    "-e", "npm_config_cache=/workspace/.npm-cache",
    "-e", "npm_config_audit=false",
    "-e", "npm_config_fund=false",
    "-e", "COREPACK_HOME=/workspace/.corepack"
  ];
  if (stage === "lifecycle") {
    args.push(
      "-v", `${monitorPath}:/opt/prooflock/install_monitor.cjs:ro`,
      "-e", "NODE_OPTIONS=--require=/opt/prooflock/install_monitor.cjs",
      "-e", "PROOFLOCK_NETWORK_ENFORCED=true",
      "-e", "PROOFLOCK_CANARY_MODE=true",
      "-e", "PROOFLOCK_CANARY_AWS_KEY=PROOFLOCK_CANARY_AWS_VALUE_7F91",
      "-e", "NPM_TOKEN=PROOFLOCK_CANARY_NPM_TOKEN_4C82"
    );
    for (const mount of options.canaryMounts || []) {
      args.push("-v", `${mount.host}:${mount.target}:ro`);
    }
  }
  args.push(image, ...command);
  return args;
}

function runCommand(dockerPath, args, options = {}) {
  return new Promise((resolve) => {
    let stdout = "";
    let stderr = "";
    let timedOut = false;
    let settled = false;
    const containerName = args[args.indexOf("--name") + 1];
    const child = spawn(dockerPath, args, { windowsHide: true, stdio: ["ignore", "pipe", "pipe"] });
    const append = (current, chunk) => `${current}${chunk.toString()}`.slice(-MAX_OUTPUT_BYTES);
    const timeout = setTimeout(() => {
      timedOut = true;
      execFile(dockerPath, ["stop", "--time", "2", containerName], () => {
        if (child.exitCode === null) child.kill();
      });
    }, options.timeoutMs || DEFAULT_TIMEOUT_MS);

    child.stdout.on("data", (chunk) => { stdout = append(stdout, chunk); });
    child.stderr.on("data", (chunk) => { stderr = append(stderr, chunk); });
    const finish = (exitCode, error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timeout);
      resolve({
        exitCode: exitCode === null ? 1 : exitCode,
        timedOut,
        error: error ? error.message : null,
        stdout: stdout.trim(),
        stderr: stderr.trim(),
        outputTruncated: stdout.length >= MAX_OUTPUT_BYTES || stderr.length >= MAX_OUTPUT_BYTES
      });
    };
    child.once("error", (error) => finish(null, error));
    child.once("close", (code) => finish(code, null));
  });
}

function parseMonitorEvents(text) {
  const events = [];
  for (const line of text.split(/\r?\n/)) {
    const index = line.indexOf(EVENT_PREFIX);
    if (index < 0) continue;
    try {
      events.push(JSON.parse(line.slice(index + EVENT_PREFIX.length)));
    } catch (error) {
      events.push({
        timestamp: new Date().toISOString(),
        type: "malformed-monitor-event",
        error: error.message
      });
    }
  }
  return events;
}

function createProcessSampler(dockerPath, containerName) {
  const processLines = new Set();
  const errors = [];
  let inFlight = false;
  let pendingResolve = null;
  const interval = setInterval(() => {
    if (inFlight) return;
    inFlight = true;
    execFile(dockerPath, ["top", containerName, "-eo", "pid,ppid,args"], (error, stdout) => {
      if (error) {
        if (!/No such container|is not running/i.test(error.message)) errors.push(error.message);
      } else {
        stdout.split(/\r?\n/).slice(1).forEach((line) => {
          if (line.trim() && processLines.size < 256) processLines.add(line.trim().slice(0, 1000));
        });
      }
      inFlight = false;
      if (pendingResolve) {
        pendingResolve();
        pendingResolve = null;
      }
    });
  }, 250);
  return {
    async stop() {
      clearInterval(interval);
      if (inFlight) await new Promise((resolve) => { pendingResolve = resolve; });
      return { snapshots: [...processLines], errors };
    }
  };
}

function parseLifecycleEvents(output) {
  return output.split(/\r?\n/)
    .filter((line) => /^\s*>\s+.+\s+(preinstall|install|postinstall|prepare|prepublish|preprepare|postprepare)\s*$/i.test(line))
    .map((line) => {
      const description = line.trim();
      return {
        timestamp: new Date().toISOString(),
        type: "lifecycle-script",
        descriptionLength: description.length,
        descriptionSha256: crypto.createHash("sha256").update(description, "utf8").digest("hex")
      };
    });
}

function referencedNodeScripts(command) {
  const match = command.match(/(?:^|\s)node(?:\.exe)?\s+(?:--[^\s]+\s+)*["']?([^"';&|]+\.[cm]?js)["']?(?:\s|$)/i);
  return match ? [match[1].trim()] : [];
}

function scanHookText(text) {
  return SUSPICIOUS_HOOK_PATTERNS
    .filter(([, pattern]) => pattern.test(text))
    .map(([signal]) => signal);
}

function inspectInstalledLifecycleHooks(workspace) {
  const root = path.resolve(workspace);
  const rootManifest = path.join(root, "package.json");
  const manifests = [];
  const structuralFindings = [];
  if (fs.existsSync(rootManifest)) {
    if (fs.lstatSync(rootManifest).isSymbolicLink()) {
      structuralFindings.push({
        package: ".",
        status: "QUARANTINED",
        signals: ["symlinked-manifest"]
      });
    } else {
      manifests.push({ directory: root, manifestPath: rootManifest });
    }
  }
  const directories = [root];
  while (directories.length) {
    const directory = directories.pop();
    const entries = fs.readdirSync(directory, { withFileTypes: true });
    for (const entry of entries) {
      if (!entry.isDirectory() || entry.isSymbolicLink() || entry.name === ".bin") continue;
      const childPath = path.join(directory, entry.name);
      directories.push(childPath);
      if (entry.name === "node_modules") continue;
      const manifestPath = path.join(childPath, "package.json");
      if (fs.existsSync(manifestPath)) {
        if (fs.lstatSync(manifestPath).isSymbolicLink()) {
          structuralFindings.push({
            package: path.relative(root, childPath),
            status: "QUARANTINED",
            signals: ["symlinked-manifest"]
          });
        } else {
          manifests.push({ directory: childPath, manifestPath });
        }
      }
    }
  }

  const hooks = [];
  const findings = [...structuralFindings];
  for (const { directory, manifestPath } of manifests) {
    const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
    for (const [hook, command] of Object.entries(manifest.scripts || {})) {
      if (!LIFECYCLE_HOOKS.has(hook) || typeof command !== "string") continue;
      const signals = scanHookText(command);
      const scripts = referencedNodeScripts(command);
      for (const script of scripts) {
        const scriptPath = path.resolve(directory, script);
        const relative = path.relative(directory, scriptPath);
        if (!relative || relative === ".." ||
            relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) {
          signals.push("script-path-outside-package");
          continue;
        }
        if (fs.existsSync(scriptPath)) {
          const scriptStat = fs.lstatSync(scriptPath);
          if (scriptStat.isSymbolicLink()) {
            signals.push("script-symlink");
          } else if (scriptStat.isFile()) {
            signals.push(...scanHookText(fs.readFileSync(scriptPath, "utf8")));
          }
        }
      }
      const record = {
        package: manifest.name || path.relative(root, directory),
        version: manifest.version || null,
        hook,
        commandLength: command.length,
        commandSha256: crypto.createHash("sha256").update(command, "utf8").digest("hex"),
        signals: [...new Set(signals)],
        status: signals.length ? "QUARANTINED" : "CLEARED"
      };
      hooks.push(record);
      if (record.signals.length) findings.push(record);
    }
  }

  return {
    status: findings.length ? "QUARANTINED" : "CLEARED",
    hooks,
    findings
  };
}

function findProjectLock(projectDirectory, manifest) {
  const npmLock = ["npm-shrinkwrap.json", "package-lock.json"]
    .find((name) => fs.existsSync(path.join(projectDirectory, name)));
  const pnpmLock = fs.existsSync(path.join(projectDirectory, "pnpm-lock.yaml"))
    ? "pnpm-lock.yaml"
    : null;
  const packageManager = typeof manifest.packageManager === "string" ? manifest.packageManager : "";

  if (packageManager.startsWith("pnpm@") && pnpmLock) {
    return { type: "pnpm", file: pnpmLock };
  }
  if (packageManager.startsWith("npm@") && npmLock) {
    return { type: "npm", file: npmLock };
  }
  if (npmLock && pnpmLock) {
    throw new Error("Both npm and pnpm lockfiles are present; declare packageManager to select one.");
  }
  if (pnpmLock) return { type: "pnpm", file: pnpmLock };
  if (npmLock) return { type: "npm", file: npmLock };
  throw new Error("A package-lock.json, npm-shrinkwrap.json, or pnpm-lock.yaml is required for sandbox installation.");
}

async function runProjectInstallSandbox(projectDirectory, options = {}) {
  const projectRoot = path.resolve(projectDirectory);
  const manifestPath = path.join(projectRoot, "package.json");
  if (!fs.existsSync(manifestPath)) throw new Error(`package.json not found in ${projectRoot}.`);
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  const preExec = scanProject(projectRoot, { includePersistence: false });
  if (preExec.status === "QUARANTINE") {
    return {
      project: manifest.name || path.basename(projectRoot),
      status: "PRE_EXEC_QUARANTINED",
      startedAt: new Date().toISOString(),
      finishedAt: new Date().toISOString(),
      preExec,
      preparation: null,
      lifecycleExecution: null,
      cleanupCompleted: true
    };
  }
  const lock = findProjectLock(projectRoot, manifest);
  const pnpmVersion = options.pnpmVersion ||
    (manifest.packageManager?.startsWith("pnpm@") ? manifest.packageManager.slice(5) : "9.15.9");
  const dockerPath = options.dockerPath || "docker";
  const image = options.image || DEFAULT_IMAGE;
  const timeoutMs = options.timeoutMs || DEFAULT_TIMEOUT_MS;
  const tempDirectory = fs.mkdtempSync(path.join(options.tempRoot || os.tmpdir(), "prooflock-install-"));
  const workspace = path.join(tempDirectory, "workspace");
  fs.mkdirSync(workspace);
  fs.chmodSync(tempDirectory, 0o777);
  fs.chmodSync(workspace, 0o777);
  fs.copyFileSync(manifestPath, path.join(workspace, "package.json"));
  fs.copyFileSync(path.join(projectRoot, lock.file), path.join(workspace, lock.file));
  const canaryDirectory = path.join(tempDirectory, "canary");
  fs.mkdirSync(canaryDirectory);
  fs.writeFileSync(path.join(canaryDirectory, ".env"), "PROOFLOCK_CANARY_AWS_KEY=PROOFLOCK_CANARY_AWS_VALUE_7F91\n");
  fs.writeFileSync(path.join(canaryDirectory, ".npmrc"), "//registry.npmjs.org/:_authToken=PROOFLOCK_CANARY_NPM_TOKEN_4C82\n");
  const canaryMounts = [
    { host: canaryDirectory, target: "/tmp/canary" }
  ];
  const monitorPath = options.monitorPath || path.join(ROOT, "src", "engine", "install_monitor.cjs");
  const startedAt = new Date();
  const prepareArgs = buildDockerArgs(workspace, monitorPath, lock.type, "prepare", { image, pnpmVersion });
  const prepareContainerName = prepareArgs[prepareArgs.indexOf("--name") + 1];
  const prepareStage = await runCommand(dockerPath, prepareArgs, { timeoutMs });

  if (prepareStage.exitCode !== 0 || prepareStage.timedOut) {
    fs.rmSync(tempDirectory, { recursive: true, force: true });
    return {
      project: manifest.name || path.basename(projectRoot),
      lockfile: lock.file,
      packageManager: lock.type,
      status: prepareStage.timedOut ? "PREPARATION_TIMED_OUT" : "PREPARATION_FAILED",
      startedAt: startedAt.toISOString(),
      finishedAt: new Date().toISOString(),
      preparation: { ...prepareStage, containerName: prepareContainerName },
      lifecycleExecution: null,
      cleanupCompleted: true
    };
  }

  const installedPreExec = scanProject(workspace, { includePersistence: true });
  if (installedPreExec.status === "QUARANTINE") {
    fs.rmSync(tempDirectory, { recursive: true, force: true });
    return {
      project: manifest.name || path.basename(projectRoot),
      lockfile: lock.file,
      packageManager: lock.type,
      status: "PRE_EXEC_QUARANTINED",
      startedAt: startedAt.toISOString(),
      finishedAt: new Date().toISOString(),
      preparation: { ...prepareStage, containerName: prepareContainerName },
      lifecycleExecution: null,
      preExec: installedPreExec,
      cleanupCompleted: true
    };
  }

  let hookInspection;
  try {
    hookInspection = inspectInstalledLifecycleHooks(workspace);
  } catch (error) {
    fs.rmSync(tempDirectory, { recursive: true, force: true });
    throw error;
  }
  if (hookInspection.findings.length) {
    fs.rmSync(tempDirectory, { recursive: true, force: true });
    return {
      project: manifest.name || path.basename(projectRoot),
      lockfile: lock.file,
      packageManager: lock.type,
      status: "LIFECYCLE_QUARANTINED",
      startedAt: startedAt.toISOString(),
      finishedAt: new Date().toISOString(),
      preparation: { ...prepareStage, containerName: prepareContainerName },
      lifecycleExecution: null,
      lifecycleHookInspection: hookInspection,
      cleanupCompleted: true
    };
  }

  const lifecycleArgs = buildDockerArgs(workspace, monitorPath, lock.type, "lifecycle", {
    image,
    pnpmVersion,
    canaryMounts
  });
  const lifecycleContainerName = lifecycleArgs[lifecycleArgs.indexOf("--name") + 1];
  const processSampler = createProcessSampler(dockerPath, lifecycleContainerName);
  const lifecycleStage = await runCommand(dockerPath, lifecycleArgs, { timeoutMs });
  const processMonitoring = await processSampler.stop();
  const output = `${lifecycleStage.stdout}\n${lifecycleStage.stderr}`;
  const finishedAt = new Date();

  fs.rmSync(tempDirectory, { recursive: true, force: true });
  return {
    project: manifest.name || path.basename(projectRoot),
    lockfile: lock.file,
    packageManager: lock.type,
    status: lifecycleStage.timedOut
      ? "LIFECYCLE_TIMED_OUT"
      : lifecycleStage.exitCode === 0 ? "COMPLETED" : "LIFECYCLE_FAILED",
    startedAt: startedAt.toISOString(),
    finishedAt: finishedAt.toISOString(),
    durationMs: finishedAt.getTime() - startedAt.getTime(),
    preparation: { ...prepareStage, containerName: prepareContainerName },
    lifecycleExecution: { ...lifecycleStage, containerName: lifecycleContainerName },
    lifecycleHookInspection: hookInspection,
    lifecycleEvents: parseLifecycleEvents(output),
    monitorEvents: parseMonitorEvents(output),
    processMonitoring,
    isolation: {
      preparationNetwork: "bridge; all package lifecycle scripts disabled",
      lifecycleNetwork: "none; outbound connections blocked by Docker network namespace",
      rootFilesystem: "read-only",
      writableMounts: ["isolated per-run package workspace"],
      capabilities: "all dropped",
      noNewPrivileges: true,
      resourceLimits: { cpus: 1, memory: "1g", pids: 64 },
      monitoringLimitations: [
        "Node.js filesystem and network API events are instrumented; native syscalls and non-Node file accesses are not individually traced.",
        "Docker top captures sampled process snapshots; very short-lived processes can be missed.",
        "Host filesystems are not mounted into the container."
      ]
    },
    cleanupCompleted: true
  };
}

module.exports = {
  runProjectInstallSandbox,
  findProjectLock,
  buildDockerArgs,
  managerCommands,
  parseMonitorEvents,
  inspectInstalledLifecycleHooks
};
