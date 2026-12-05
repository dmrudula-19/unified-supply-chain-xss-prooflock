const { spawn } = require("node:child_process");

const EVENT_PREFIX = "PROOFLOCK_BPF:";

function createEbpfCollector(options = {}) {
  const platform = options.platform || process.platform;
  const pid = options.pid;
  if (platform !== "linux") {
    return {
      status: "UNAVAILABLE",
      reason: "eBPF syscall collection requires a Linux host.",
      stop: async () => ({ status: "UNAVAILABLE", reason: "eBPF syscall collection requires a Linux host.", events: [] })
    };
  }
  if (!Number.isInteger(pid) || pid <= 0) {
    return {
      status: "UNAVAILABLE",
      reason: "A positive target process ID is required.",
      stop: async () => ({ status: "UNAVAILABLE", reason: "A positive target process ID is required.", events: [] })
    };
  }

  const program = [
    `tracepoint:syscalls:sys_enter_execve /pid == ${pid}/ { printf("${EVENT_PREFIX}process\\n"); }`,
    `tracepoint:syscalls:sys_enter_connect /pid == ${pid}/ { printf("${EVENT_PREFIX}network\\n"); }`,
    `tracepoint:syscalls:sys_enter_openat /pid == ${pid} && (args->flags & 3) != 0/ { printf("${EVENT_PREFIX}filesystem\\n"); }`,
    `tracepoint:syscalls:sys_enter_openat /pid == ${pid} && (str(args->filename) == "/tmp/canary/.env" || str(args->filename) == "/tmp/canary/.npmrc")/ { printf("${EVENT_PREFIX}canary-openat\\n"); }`
  ].join(" ");
  const child = spawn(options.bpftracePath || "bpftrace", ["-q", "-e", program], {
    stdio: ["ignore", "pipe", "pipe"]
  });
  let stdout = "";
  let stderr = "";
  let spawnError = null;
  let closed = false;
  let exitCode = null;
  child.stdout.on("data", (chunk) => { stdout = `${stdout}${chunk.toString()}`.slice(-100000); });
  child.stderr.on("data", (chunk) => { stderr = `${stderr}${chunk.toString()}`.slice(-10000); });
  child.once("error", (error) => { spawnError = error; });
  child.once("close", (code) => {
    exitCode = code;
    closed = true;
  });

  return {
    status: "STARTING",
    async stop() {
      if (!closed && child.exitCode === null) child.kill("SIGINT");
      if (!closed) {
        await new Promise((resolve) => {
          const timeout = setTimeout(resolve, 2000);
          child.once("close", () => {
            clearTimeout(timeout);
            resolve();
          });
        });
      }
      const events = stdout.split(/\r?\n/)
        .filter((line) => line.includes(EVENT_PREFIX))
        .map((line) => line.slice(line.indexOf(EVENT_PREFIX) + EVENT_PREFIX.length).trim())
        .filter((event) => ["process", "network", "filesystem", "canary-openat"].includes(event));
      const error = spawnError?.message ||
        (exitCode !== null && exitCode !== 0 ? stderr.trim() || `bpftrace exited with code ${exitCode}.` : null);
      return {
        status: error ? "UNAVAILABLE" : "AVAILABLE",
        reason: error,
        events,
        scope: "Target process syscalls only; descendants and events before collector attachment are not covered."
      };
    }
  };
}

module.exports = { createEbpfCollector };
