const childProcess = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const net = require("node:net");
const path = require("node:path");

const EVENT_PREFIX = "PROOFLOCK_INSTALL_EVENT:";
const SENSITIVE_PATHS = [
  /^\/root(?:\/|$)/,
  /^\/home\/[^/]+\/\.ssh(?:\/|$)/,
  /^\/etc\/(?:passwd|shadow|sudoers)(?:$|\/)/,
  /^\/proc\/self\/environ$/,
  /^\/(?:run|var\/run)\/secrets(?:\/|$)/,
  /^\/var\/run\/docker\.sock$/,
  /^[A-Za-z]:\\Users\\[^\\]+\\\.ssh(?:\\|$)/i,
  /^[A-Za-z]:\\Users\\[^\\]+\\\.aws(?:\\|$)/i,
  /^[A-Za-z]:\\Users\\[^\\]+\\(?:\.npmrc|\.git-credentials)$/i,
  /^\/(?:[^/]+\/)*\.vscode(?:\/|$)/,
  /^\/(?:[^/]+\/)*\.cursor(?:\/|$)/,
  /^\/(?:[^/]+\/)*\.claude(?:\/|$)/,
  /^\/(?:[^/]+\/)*\.github\/workflows(?:\/|$)/,
  /^[A-Za-z]:[\\/](?:[^\\/]+[\\/])*\.vscode(?:[\\/]|$)/i,
  /^[A-Za-z]:[\\/](?:[^\\/]+[\\/])*\.cursor(?:[\\/]|$)/i,
  /^[A-Za-z]:[\\/](?:[^\\/]+[\\/])*\.claude(?:[\\/]|$)/i,
  /^[A-Za-z]:[\\/](?:[^\\/]+[\\/])*\.github[\\/]workflows(?:[\\/]|$)/i
];
const CANARY_PATHS = new Set([
  "/tmp/canary/.env",
  "/tmp/canary/.npmrc"
]);
const CANARY_VALUES = new Set([
  "PROOFLOCK_CANARY_AWS_VALUE_7F91",
  "PROOFLOCK_CANARY_NPM_TOKEN_4C82"
]);
const CANARY_ENV_KEYS = new Set([
  "PROOFLOCK_CANARY_AWS_KEY",
  "NPM_TOKEN"
]);
const FILESYSTEM_WRITE_METHODS = new Set([
  "appendFile", "appendFileSync", "chmod", "chmodSync", "createWriteStream",
  "mkdir", "mkdirSync", "rename", "renameSync", "rm",
  "rmSync", "unlink", "unlinkSync", "writeFile", "writeFileSync"
]);
const EXPECTED_CAPABILITIES = new Set(
  JSON.parse(process.env.PROOFLOCK_EXPECTED_CAPABILITIES || "[]")
);

function record(type, details) {
  process.stderr.write(`${EVENT_PREFIX}${JSON.stringify({
    timestamp: new Date().toISOString(),
    type,
    ...details
  })}\n`);
}

function pathValue(value) {
  if (typeof value === "string") return value;
  if (Buffer.isBuffer(value)) return value.toString();
  if (value instanceof URL) return value.pathname;
  return null;
}

function observeSensitivePath(method, value, flags) {
  const rawPath = pathValue(value);
  if (!rawPath) return false;
  const resolvedPath = path.resolve(rawPath);
  if (CANARY_PATHS.has(resolvedPath) || CANARY_PATHS.has(rawPath)) {
    record("canary-hit", {
      method,
      kind: "canary-file-open",
      path: rawPath,
      action: "QUARANTINE"
    });
    return true;
  }
  if (SENSITIVE_PATHS.some((pattern) => pattern.test(resolvedPath))) {
    record("sensitive-path-access-attempt", {
      method,
      path: resolvedPath,
      flags: typeof flags === "string" ? flags : undefined
    });
    return true;
  }
  return false;
}

function isModuleLoaderOperation() {
  const caller = new Error().stack?.split("\n")
    .find((line) => line.trim().startsWith("at ") && !line.includes(__filename));
  return /(?:node:internal\/modules\/(?:cjs\/loader|helpers|run_main)|internal\/modules\/(?:cjs\/loader|helpers|run_main))/.test(caller || "");
}

function blockedError(capability, method, force = false) {
  if (process.env.PROOFLOCK_BLOCK_CAPABILITY_DRIFT !== "true" ||
      (!force && EXPECTED_CAPABILITIES.has(capability))) return null;
  record("capability-drift-blocked", { capability, method });
  const error = new Error(`Unexpected ${capability} capability blocked at ${method}.`);
  error.code = "PROOFLOCK_CAPABILITY_DRIFT";
  return error;
}

function isWriteOperation(method, args) {
  if (FILESYSTEM_WRITE_METHODS.has(method)) return true;
  if (method !== "open" && method !== "openSync") return false;
  const flags = args[1];
  if (typeof flags === "number") return (flags & (1 | 2 | 64 | 512)) !== 0;
  return typeof flags === "string" && /[wax+]/i.test(flags);
}

function wrapFileSystem(target, method) {
  const original = target[method];
  if (typeof original !== "function") return;
  target[method] = function (...args) {
    const sensitivePath = observeSensitivePath(method, args[0], args[1]);
    if (process.env.PROOFLOCK_BLOCK_CAPABILITY_DRIFT === "true" && sensitivePath) {
      const error = blockedError("filesystem", method, true);
      if (error) throw error;
    }
    if (process.env.PROOFLOCK_MONITOR_FILES === "true" && !isModuleLoaderOperation()) {
      record("filesystem-access-attempt", { method });
      const error = blockedError("filesystem", method);
      if (error) throw error;
    } else if (isWriteOperation(method, args)) {
      record("filesystem-write-attempt", { method });
      const error = blockedError("filesystem", method);
      if (error) throw error;
    }
    if (method === "rename" || method === "renameSync") {
      const targetIsSensitive = observeSensitivePath(method, args[1], args[2]);
      if (process.env.PROOFLOCK_BLOCK_CAPABILITY_DRIFT === "true" && targetIsSensitive) {
        const error = blockedError("filesystem", method, true);
        if (error) throw error;
      }
    }
    return original.apply(this, args);
  };
}

[
  "access", "accessSync", "appendFile", "appendFileSync", "chmod", "chmodSync",
  "createReadStream", "createWriteStream", "lstat", "lstatSync", "mkdir",
  "mkdirSync", "open", "openSync", "readFile", "readFileSync", "readdir",
  "readdirSync", "realpath", "realpathSync", "rename", "renameSync", "rm",
  "rmSync", "stat", "statSync", "unlink", "unlinkSync", "writeFile", "writeFileSync"
].forEach((method) => wrapFileSystem(fs, method));

try {
  const promises = fs.promises;
  [
    "access", "copyFile", "lstat", "mkdir", "open", "readFile", "readdir",
    "realpath", "rename", "rm", "stat", "unlink", "writeFile"
  ].forEach((method) => wrapFileSystem(promises, method));
} catch (error) {
  record("monitor-initialization-error", { component: "fs.promises", error: error.message });
}

if (process.env.PROOFLOCK_CANARY_MODE === "true") {
  const originalEnvironment = process.env;
  process.env = new Proxy(originalEnvironment, {
    ownKeys(target) {
      return Reflect.ownKeys(target).filter((key) =>
        typeof key !== "string" || !CANARY_ENV_KEYS.has(key)
      );
    },
    getOwnPropertyDescriptor(target, key) {
      if (typeof key === "string" && CANARY_ENV_KEYS.has(key)) return undefined;
      return Reflect.getOwnPropertyDescriptor(target, key);
    },
    get(target, key) {
      if (typeof key === "string" && CANARY_ENV_KEYS.has(key)) {
        record("canary-hit", {
          kind: "canary-environment-read",
          key,
          action: "QUARANTINE"
        });
        throw new Error(`ProofLock canary environment key ${key} accessed.`);
      }
      return target[key];
    }
  });
}

[
  "exec", "execFile", "execFileSync", "execSync", "fork", "spawn", "spawnSync"
].forEach((method) => {
  const original = childProcess[method];
  if (typeof original !== "function") return;
  childProcess[method] = function (...args) {
    const command = args[0];
    record("process-spawn-attempt", {
      method,
      commandSha256: crypto.createHash("sha256")
        .update(typeof command === "string" ? command : String(command), "utf8")
        .digest("hex"),
      argumentCount: Array.isArray(args[1]) ? args[1].length : 0
    });
    const error = blockedError("process", method);
    if (error) throw error;
    return original.apply(this, args);
  };
});

const originalConnect = net.Socket.prototype.connect;
net.Socket.prototype.connect = function (...args) {
  const first = args[0];
  const options = typeof first === "object" && first !== null
    ? first
    : { host: args[1], port: first };
  record("outbound-network-attempt", {
    api: "net.Socket.connect",
    host: options.host || options.hostname || "localhost",
    port: options.port || null
  });
  const error = blockedError("network", "net.Socket.connect");
  if (error) throw error;
  return originalConnect.apply(this, args);
};

const originalSocketWrite = net.Socket.prototype.write;
net.Socket.prototype.write = function (chunk, ...rest) {
  const text = Buffer.isBuffer(chunk) ? chunk.toString("utf8") : String(chunk);
  for (const canaryValue of CANARY_VALUES) {
    if (text.includes(canaryValue) || text.includes(canaryValue.replace("VALUE_", "KEY"))) {
      record("canary-hit", {
        kind: "canary-token-transmission",
        pattern: canaryValue,
        action: "QUARANTINE"
      });
      const error = blockedError("network", "net.Socket.write", true);
      if (error) throw error;
    }
  }
  return originalSocketWrite.call(this, chunk, ...rest);
};

if (typeof globalThis.fetch === "function") {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = function (input, ...args) {
    let destination = "unknown";
    try {
      destination = new URL(typeof input === "string" ? input : input.url).host;
    } catch (error) {
      destination = "unparseable";
    }
    record("outbound-network-attempt", { api: "fetch", destination });
    const error = blockedError("network", "fetch");
    if (error) return Promise.reject(error);
    return originalFetch.call(this, input, ...args);
  };
}

record("monitor-ready", {
  networkEnforcedExternally: process.env.PROOFLOCK_NETWORK_ENFORCED === "true",
  sensitivePathMonitoring: "Node.js filesystem API calls only; sensitive paths and canary files are blocked and reported",
  processMonitoring: "Node.js child_process API calls plus Docker process snapshots"
});
