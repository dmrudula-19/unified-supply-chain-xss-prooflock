const fs = require("node:fs");
const path = require("node:path");

function isCanaryEvent(event) {
  if (typeof event === "string") return event.startsWith("canary");
  return Boolean(event && typeof event === "object" && (
    event.type === "canary-hit" ||
    event.type === "canary-openat" ||
    event.kind?.startsWith("canary")
  ));
}

function canaryEvidence(event, source) {
  if (!isCanaryEvent(event)) return null;
  if (typeof event === "string") {
    return { source, type: event };
  }
  return {
    source,
    type: event.type || event.kind || "canary-event",
    kind: event.kind || null,
    path: event.path || null,
    key: event.key || null,
    action: event.action || null
  };
}

function normalizeSyscall(event) {
  const type = typeof event === "string" ? event : event?.type;
  const syscall = {
    process: "execve",
    execve: "execve",
    filesystem: "openat",
    openat: "openat",
    network: "connect",
    connect: "connect",
    "canary-openat": "openat"
  }[type];
  return syscall ? { syscall, source: "eBPF" } : null;
}

function createDynamicTelemetryRecord(report) {
  if (!report || typeof report.target !== "string" || !report.target.trim()) {
    throw new TypeError("Dynamic telemetry requires the executed target path.");
  }

  const monitorEvents = Array.isArray(report.monitorEvents) ? report.monitorEvents : [];
  const ebpfEvents = Array.isArray(report.eBpfTelemetry?.events)
    ? report.eBpfTelemetry.events
    : [];
  const rawExitCode = Number.isInteger(report.exit_code)
    ? report.exit_code
    : Number.isInteger(report.exitCode) ? report.exitCode : null;
  const exitCode = rawExitCode ?? (report.timedOut ? 124 : 1);
  const runtimeStatus = report.runtime_status ||
    (exitCode === 0 ? "COMPLETED" : "FAILED");
  const networkEgress = Array.isArray(report.network_egress)
    ? report.network_egress
    : [
        ...monitorEvents
          .filter((event) => event.type === "outbound-network-attempt")
          .map((event) => ({ ...event, source: "Node.js API monitor" })),
        ...ebpfEvents
          .filter((event) => event === "network" || event?.type === "connect")
          .map((event) => ({ syscall: "connect", source: "eBPF" }))
      ];
  const syscallTrace = Array.isArray(report.syscall_trace)
    ? report.syscall_trace
    : ebpfEvents.map(normalizeSyscall).filter(Boolean);
  const evidence = Array.isArray(report.canary_evidence)
    ? report.canary_evidence
    : [
        ...monitorEvents.map((event) => canaryEvidence(event, "Node.js API monitor")),
        ...ebpfEvents.map((event) => canaryEvidence(event, "eBPF"))
      ].filter(Boolean);
  const updated = new Date().toISOString();

  return {
    ...report,
    target: report.target,
    runtime_status: runtimeStatus,
    exit_code: exitCode,
    updated,
    network_egress: networkEgress,
    network_egress_status: report.network_egress_status ||
      "Observed by the Node.js API monitor; native and non-Node traffic may be unobserved.",
    syscall_trace: syscallTrace,
    syscall_trace_status: report.syscall_trace_status ||
      report.eBpfTelemetry?.status || "UNAVAILABLE",
    canary_hits: Number.isInteger(report.canary_hits) ? report.canary_hits : evidence.length,
    canary_evidence: evidence,
    timestamp: updated,
    updatedAt: updated
  };
}

function writeDynamicTelemetryArtifact(filePath, report) {
  const record = createDynamicTelemetryRecord(report);
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, `${JSON.stringify(record, null, 2)}\n`);
  return record;
}

module.exports = {
  createDynamicTelemetryRecord,
  writeDynamicTelemetryArtifact
};
