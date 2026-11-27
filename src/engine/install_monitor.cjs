const childProcess = require("node:child_process");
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
  /^\/var\/run\/docker\.sock$/
];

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
  if (!rawPath) return;
  const resolvedPath = path.resolve(rawPath);
  if (SENSITIVE_PATHS.some((pattern) => pattern.test(resolvedPath))) {
    record("sensitive-path-access-attempt", {
      method,
      path: resolvedPath,
      flags: typeof flags === "string" ? flags : undefined
    });
  }
}

function wrapFileSystem(target, method) {
  const original = target[method];
  if (typeof original !== "function") return;
  target[method] = function (...args) {
    observeSensitivePath(method, args[0], args[1]);
    if (method === "rename" || method === "renameSync") {
      observeSensitivePath(method, args[1], args[2]);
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

[
  "exec", "execFile", "execFileSync", "execSync", "fork", "spawn", "spawnSync"
].forEach((method) => {
  const original = childProcess[method];
  if (typeof original !== "function") return;
  childProcess[method] = function (...args) {
    const command = args[0];
    const commandArgs = Array.isArray(args[1]) ? args[1].slice(0, 40) : [];
    record("process-spawn-attempt", {
      method,
      command: typeof command === "string" ? command.slice(0, 500) : String(command),
      args: commandArgs.map((value) => String(value).slice(0, 250))
    });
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
  return originalConnect.apply(this, args);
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
    return originalFetch.call(this, input, ...args);
  };
}

record("monitor-ready", {
  networkEnforcedExternally: true,
  sensitivePathMonitoring: "Node.js filesystem API calls only",
  processMonitoring: "Node.js child_process API calls plus Docker process snapshots"
});
