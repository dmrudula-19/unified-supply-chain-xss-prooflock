const parser = require("@babel/parser");
const traverse = require("@babel/traverse").default;

const PROCESS_CALLS = new Set([
  "exec", "execSync", "execFile", "execFileSync", "spawn", "spawnSync", "fork"
]);
const FILESYSTEM_CALLS = new Set([
  "access", "appendFile", "chmod", "createReadStream", "createWriteStream",
  "lstat", "mkdir", "open", "readFile", "readdir", "realpath", "rename",
  "rm", "stat", "unlink", "writeFile"
]);
const NETWORK_CALLS = new Set(["connect", "request", "get", "fetch"]);

function moduleNames(source) {
  const normalized = source.replace(/^node:/, "");
  if (["child_process", "worker_threads"].includes(normalized)) return "process";
  if (["fs", "fs/promises"].includes(normalized)) return "filesystem";
  if (["net", "http", "https", "dgram", "tls"].includes(normalized)) return "network";
  return null;
}

function expectedCapabilities(source) {
  const ast = parser.parse(source, {
    sourceType: "unambiguous",
    plugins: ["jsx", "typescript"]
  });
  const expected = new Set();
  const evidence = [];
  const moduleBindings = new Map();
  const destructuredBindings = new Map();

  function add(capability, node, reason) {
    expected.add(capability);
    evidence.push({
      capability,
      line: node.loc?.start.line || null,
      reason
    });
  }

  traverse(ast, {
    ImportDeclaration(path) {
      const capability = moduleNames(path.node.source.value);
      if (!capability) return;
      for (const specifier of path.get("specifiers")) {
        if (specifier.isImportDefaultSpecifier() || specifier.isImportNamespaceSpecifier()) {
          moduleBindings.set(specifier.node.local.name, capability);
          add(capability, specifier.node, `import ${path.node.source.value}`);
        } else if (specifier.isImportSpecifier()) {
          destructuredBindings.set(specifier.node.local.name, capability);
          add(capability, specifier.node, `import ${path.node.source.value}`);
        }
      }
    },
    VariableDeclarator(path) {
      const init = path.get("init");
      if (!init.isCallExpression() || !init.get("callee").isIdentifier({ name: "require" })) return;
      const argument = init.get("arguments")[0];
      if (!argument?.isStringLiteral()) return;
      const capability = moduleNames(argument.node.value);
      if (!capability) return;
      if (path.get("id").isIdentifier()) {
        moduleBindings.set(path.node.id.name, capability);
        add(capability, path.node, `require(${argument.node.value})`);
      } else if (path.get("id").isObjectPattern()) {
        for (const property of path.get("id.properties")) {
          if (!property.isObjectProperty()) continue;
          const local = property.get("value");
          if (!local.isIdentifier()) continue;
          destructuredBindings.set(local.node.name, capability);
          add(capability, property.node, `require(${argument.node.value})`);
        }
      }
    },
    CallExpression(path) {
      const callee = path.get("callee");
      if (callee.isIdentifier({ name: "fetch" })) {
        add("network", path.node, "fetch()");
      } else if (callee.isIdentifier() && destructuredBindings.has(callee.node.name)) {
        const capability = destructuredBindings.get(callee.node.name);
        const name = callee.node.name;
        if ((capability === "process" && PROCESS_CALLS.has(name)) ||
            (capability === "filesystem" && FILESYSTEM_CALLS.has(name)) ||
            (capability === "network" && NETWORK_CALLS.has(name))) {
          add(capability, path.node, `${name}()`);
        }
      } else if (callee.isMemberExpression() && callee.get("object").isIdentifier()) {
        const capability = moduleBindings.get(callee.node.object.name);
        const property = callee.get("property");
        const name = property.isIdentifier()
          ? property.node.name
          : property.isStringLiteral() ? property.node.value : "";
        if ((capability === "process" && PROCESS_CALLS.has(name)) ||
            (capability === "filesystem" && FILESYSTEM_CALLS.has(name)) ||
            (capability === "network" && NETWORK_CALLS.has(name))) {
          add(capability, path.node, `${name}()`);
        }
      }
    }
  });

  return { expected: [...expected].sort(), evidence };
}

function eventCapability(event) {
  if (typeof event === "string") {
    return ["process", "filesystem", "network"].includes(event) ? event : null;
  }
  if (!event || typeof event !== "object") return null;
  if (event.type === "capability-drift-blocked" &&
      ["process", "filesystem", "network"].includes(event.capability)) return event.capability;
  if (["process-spawn-attempt", "execve"].includes(event.type)) return "process";
  if (["filesystem-write-attempt", "filesystem-access-attempt", "sensitive-path-access-attempt", "openat", "canary-openat", "canary-hit"].includes(event.type) ||
      (event.kind && ["canary-file-open", "canary-environment-read"].includes(event.kind))) {
    return "filesystem";
  }
  if (["outbound-network-attempt", "connect"].includes(event.type) ||
      (event.kind && ["canary-token-transmission"].includes(event.kind))) return "network";
  return null;
}

function compareCapabilities(expected, observations, observerStatus) {
  const expectedSet = new Set(expected);
  const observed = [...new Set(observations.map(eventCapability).filter(Boolean))].sort();
  const unexpected = observed.filter((capability) => !expectedSet.has(capability));
  return {
    status: unexpected.length
      ? "DRIFT_DETECTED"
      : observerStatus === "AVAILABLE" ? "MATCHED" : "UNVERIFIED",
    expected: [...expectedSet].sort(),
    observed,
    unexpected,
    observerStatus
  };
}

module.exports = { expectedCapabilities, compareCapabilities, eventCapability };
