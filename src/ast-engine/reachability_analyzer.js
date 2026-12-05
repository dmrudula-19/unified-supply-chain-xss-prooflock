const crypto = require("node:crypto");
const fs = require("node:fs");
const parser = require("@babel/parser");
const traverse = require("@babel/traverse").default;

const SOURCE_PROPERTIES = {
  location: new Set(["search", "hash", "href"]),
  document: new Set(["URL", "referrer"]),
  req: new Set(["query", "body", "params"]),
  request: new Set(["query", "body", "params"])
};
const SINK_PROPERTIES = new Set(["innerHTML", "outerHTML"]);
const ENTRYPOINT_METHODS = new Set([
  "addEventListener", "on", "once", "get", "post", "put", "patch",
  "delete", "use", "route", "subscribe", "setTimeout", "setInterval",
  "requestAnimationFrame"
]);

function propertyName(node) {
  if (!node || node.type !== "MemberExpression") return null;
  if (!node.computed && node.property.type === "Identifier") return node.property.name;
  if (node.computed && node.property.type === "StringLiteral") return node.property.value;
  return null;
}

function sourceName(node) {
  if (!node || node.type !== "MemberExpression") return null;
  const name = propertyName(node);
  if (!name) return null;
  if (node.object.type === "Identifier" && SOURCE_PROPERTIES[node.object.name]?.has(name)) {
    return `${node.object.name}.${name}`;
  }
  if (
    node.object.type === "MemberExpression" &&
    propertyName(node.object) === "location" &&
    node.object.object.type === "Identifier" &&
    ["window", "document", "globalThis"].includes(node.object.object.name) &&
    SOURCE_PROPERTIES.location.has(name)
  ) {
    return `${node.object.object.name}.location.${name}`;
  }
  return null;
}

function isSourceNode(node) {
  return Boolean(sourceName(node));
}

function childNodes(node) {
  if (!node || typeof node !== "object") return [];
  return Object.entries(node)
    .filter(([key]) => !["loc", "start", "end", "extra"].includes(key))
    .flatMap(([, value]) => Array.isArray(value)
      ? value.filter((item) => item && typeof item.type === "string")
      : value && typeof value.type === "string" ? [value] : []);
}

function sourceNodes(node, output = []) {
  if (!node || typeof node !== "object") return output;
  if (isSourceNode(node)) output.push(node);
  for (const child of childNodes(node)) sourceNodes(child, output);
  return output;
}

function addShortestFlow(flows, source, variables) {
  const current = flows.get(source.id);
  const next = { source, variables };
  if (!current || variables.length < current.variables.length) {
    flows.set(source.id, next);
    return true;
  }
  return false;
}

function analyzeSource(code, options = {}) {
  const filePath = options.filePath || "<source>";
  const ast = parser.parse(code, {
    sourceType: "unambiguous",
    plugins: ["jsx", "typescript"]
  });
  const recordsByNode = new Map();
  const recordsByBinding = new Map();
  const recordsByName = new Map();
  const sourceRecordsByNode = new Map();
  const sourceRecords = new Map();
  const taintFlows = new Map();
  const returnFlows = new Map();
  const entrypoints = [];
  const functionRecords = [];
  const exportedApi = [];
  const sideEffects = [];

  function recordForPath(functionPath) {
    return functionPath ? recordsByNode.get(functionPath.node) || null : null;
  }

  function addEntrypoint(record, reason, line) {
    if (!record) return;
    if (!entrypoints.some((entry) => entry.record === record && entry.reason === reason)) {
      entrypoints.push({ record, reason, line });
    }
  }

  function addExportedApi(name, kind, line) {
    if (!name) return;
    if (!exportedApi.some((item) => item.name === name && item.kind === kind)) {
      exportedApi.push({ name, kind, line });
    }
  }

  function addSideEffect(kind, operation, node, detail) {
    if (!node?.loc) return;
    const line = node.loc.start.line;
    if (!sideEffects.some((item) =>
      item.kind === kind && item.operation === operation && item.line === line)) {
      sideEffects.push({ kind, operation, line, detail: detail || null });
    }
  }

  function addBindingFlow(binding, flow) {
    if (!binding) return false;
    let flows = taintFlows.get(binding);
    if (!flows) {
      flows = new Map();
      taintFlows.set(binding, flows);
    }
    const name = binding.identifier?.name || "parameter";
    const variables = flow.variables.includes(name)
      ? flow.variables
      : [...flow.variables, name];
    return addShortestFlow(flows, flow.source, variables);
  }

  function flowsFor(expressionPath) {
    const flows = new Map();
    if (!expressionPath || !expressionPath.node) return flows;

    const addSourceNode = (node) => {
      const source = sourceRecordsByNode.get(node);
      if (source) addShortestFlow(flows, source, []);
    };
    const addIdentifier = (identifierPath) => {
      const binding = identifierPath.scope.getBinding(identifierPath.node.name);
      for (const flow of taintFlows.get(binding)?.values() || []) {
        addShortestFlow(flows, flow.source, flow.variables);
      }
    };
    const addCallReturn = (callPath) => {
      const targets = resolveTargets(callPath.get("callee"));
      for (const target of targets) {
        for (const flow of returnFlows.get(target)?.values() || []) {
          const callLabel = `${target.name}()`;
          const variables = flow.variables.includes(callLabel)
            ? flow.variables
            : [...flow.variables, callLabel];
          addShortestFlow(flows, flow.source, variables);
        }
      }
    };

    if (expressionPath.isMemberExpression()) addSourceNode(expressionPath.node);
    if (expressionPath.isIdentifier()) addIdentifier(expressionPath);
    if (expressionPath.isCallExpression()) addCallReturn(expressionPath);
    expressionPath.traverse({
      MemberExpression(path) {
        addSourceNode(path.node);
      },
      Identifier(path) {
        addIdentifier(path);
      },
      CallExpression(path) {
        addCallReturn(path);
      }
    });
    return flows;
  }

  function resolveTargets(calleePath) {
    if (calleePath.isIdentifier()) {
      const binding = calleePath.scope.getBinding(calleePath.node.name);
      const record = recordsByBinding.get(binding);
      return record ? [record] : [];
    }
    if (calleePath.isMemberExpression()) {
      const methodName = propertyName(calleePath.node);
      const matches = methodName ? recordsByName.get(methodName) || [] : [];
      return matches.length === 1 ? matches : [];
    }
    return [];
  }

  function callbackRecord(argumentPath) {
    if (argumentPath.isFunctionExpression() || argumentPath.isArrowFunctionExpression() ||
        argumentPath.isObjectMethod()) {
      return recordsByNode.get(argumentPath.node) || null;
    }
    if (argumentPath.isIdentifier()) {
      const binding = argumentPath.scope.getBinding(argumentPath.node.name);
      return recordsByBinding.get(binding) || null;
    }
    return null;
  }

  traverse(ast, {
    Function(path) {
      const node = path.node;
      let name = node.id?.name || null;
      let binding = null;
      if (path.isFunctionDeclaration() && name) {
        binding = path.parentPath.scope.getBinding(name);
      } else if (path.isFunctionExpression() && name) {
        binding = path.scope.getBinding(name);
      } else if (path.parentPath.isVariableDeclarator() &&
          path.parentPath.node.id.type === "Identifier") {
        name = path.parentPath.node.id.name;
        binding = path.parentPath.scope.getBinding(name);
      } else if (path.parentPath.isAssignmentExpression() &&
          path.parentPath.node.left.type === "Identifier") {
        name = path.parentPath.node.left.name;
        binding = path.parentPath.scope.getBinding(name);
      } else if (path.isObjectMethod() || path.isClassMethod()) {
        name = propertyName({ type: "MemberExpression", computed: node.computed, property: node.key }) ||
          node.key.name || null;
      }
      name = name || `<anonymous@${node.loc?.start.line || 0}>`;
      const record = {
        name,
        node,
        path,
        binding,
        edges: []
      };
      recordsByNode.set(node, record);
      functionRecords.push(record);
      if (binding) recordsByBinding.set(binding, record);
      const namedRecords = recordsByName.get(name) || [];
      namedRecords.push(record);
      recordsByName.set(name, namedRecords);
    },
    MemberExpression(path) {
      const name = sourceName(path.node);
      if (!name) return;
      const id = `${name}:${path.node.start}`;
      const source = {
        id,
        name,
        line: path.node.loc?.start.line || null,
        column: path.node.loc ? path.node.loc.start.column + 1 : null,
        variable: null
      };
      sourceRecordsByNode.set(path.node, source);
      sourceRecords.set(id, source);
    }
  });

  for (const record of functionRecords) returnFlows.set(record, new Map());

  const addCallEdge = (caller, callee, line, kind = "call") => {
    if (!caller || !callee) return;
    if (!caller.edges.some((edge) => edge.to === callee && edge.line === line && edge.kind === kind)) {
      caller.edges.push({ to: callee, line, kind });
    }
  };

  traverse(ast, {
    CallExpression(path) {
      const caller = recordForPath(path.getFunctionParent());
      const targets = resolveTargets(path.get("callee"));
      for (const target of targets) {
        if (caller) addCallEdge(caller, target, path.node.loc?.start.line || null);
        else addEntrypoint(target, "module-call", path.node.loc?.start.line || null);
      }

      const methodName = propertyName(path.node.callee);
      for (const argumentPath of path.get("arguments")) {
        const callback = callbackRecord(argumentPath);
        if (!callback) continue;
        if (caller) {
          addCallEdge(caller, callback, path.node.loc?.start.line || null, "callback");
        } else {
          addEntrypoint(
            callback,
            ENTRYPOINT_METHODS.has(methodName) ? "registered-callback" : "module-callback",
            path.node.loc?.start.line || null
          );
        }
      }
    },
    ExportNamedDeclaration(path) {
      const declaration = path.get("declaration");
      if (declaration.isFunctionDeclaration()) {
        addExportedApi(declaration.node.id?.name, "named-export", declaration.node.loc?.start.line || null);
        addEntrypoint(recordsByNode.get(declaration.node), "export", path.node.loc?.start.line || null);
      } else if (declaration.isVariableDeclaration()) {
        for (const item of declaration.get("declarations")) {
          if (!item.get("id").isIdentifier()) continue;
          addExportedApi(item.node.id.name, "named-export", item.node.loc?.start.line || null);
          const binding = item.scope.getBinding(item.node.id.name);
          addEntrypoint(recordsByBinding.get(binding), "export", path.node.loc?.start.line || null);
        }
      } else {
        for (const specifier of path.get("specifiers")) {
          if (!specifier.isExportSpecifier()) continue;
          addExportedApi(specifier.node.exported.name || specifier.node.exported.value,
            "named-export", specifier.node.loc?.start.line || null);
        }
      }
    },
    ExportDefaultDeclaration(path) {
      const declaration = path.get("declaration");
      addExportedApi(
        declaration.isIdentifier() ? declaration.node.name : "default",
        "default-export",
        declaration.node.loc?.start.line || null
      );
      const record = recordsByNode.get(declaration.node) ||
        (declaration.isIdentifier()
          ? recordsByBinding.get(declaration.scope.getBinding(declaration.node.name))
          : null);
      addEntrypoint(record, "default-export", path.node.loc?.start.line || null);
    }
  });

  traverse(ast, {
    AssignmentExpression(path) {
      const left = path.node.left;
      if (left.type !== "MemberExpression" || left.object.type !== "Identifier") return;
      const isModuleExport = left.object.name === "module" && propertyName(left) === "exports";
      const isNamedExport = left.object.name === "exports";
      if (!isModuleExport && !isNamedExport) return;
      const right = path.get("right");
      if (isModuleExport) {
        addExportedApi(right.isIdentifier() ? right.node.name : "<module.exports>", "commonjs-export", path.node.loc?.start.line || null);
      } else if (isNamedExport && left.property) {
        addExportedApi(propertyName(left) || "<exports>", "named-commonjs-export", path.node.loc?.start.line || null);
      }
      const record = right.isIdentifier()
        ? recordsByBinding.get(right.scope.getBinding(right.node.name))
        : recordsByNode.get(right.node);
      addEntrypoint(record, "commonjs-export", path.node.loc?.start.line || null);
    }
  });

  const filesystemBindings = new Set(["fs", "fsp", "promises"]);
  const processBindings = new Set(["child_process", "childProcess", "cp"]);
  traverse(ast, {
    ImportDeclaration(path) {
      if (!path.getFunctionParent()) {
        const moduleName = path.node.source.value.replace(/^node:/, "");
        for (const specifier of path.get("specifiers")) {
          const localName = specifier.node.local.name;
          if (["fs", "fs/promises"].includes(moduleName)) filesystemBindings.add(localName);
          if (["child_process"].includes(moduleName)) processBindings.add(localName);
        }
      }
    },
    VariableDeclarator(path) {
      if (path.getFunctionParent()) return;
      const init = path.get("init");
      if (!init?.isCallExpression() || !init.get("callee").isIdentifier({ name: "require" })) return;
      const argument = init.get("arguments")[0];
      if (!argument?.isStringLiteral()) return;
      const moduleName = argument.node.value.replace(/^node:/, "");
      if (!path.get("id").isIdentifier() || !["fs", "fs/promises", "child_process"].includes(moduleName)) return;
      if (["fs", "fs/promises"].includes(moduleName)) filesystemBindings.add(path.node.id.name);
      if (moduleName === "child_process") processBindings.add(path.node.id.name);
    },
    MemberExpression(path) {
      if (path.getFunctionParent()) return;
      const name = propertyName(path.node);
      if (path.node.object.type === "Identifier" &&
          path.node.object.name === "process" && name === "env") {
        addSideEffect("environment", "process.env read", path.node, "top-level environment access");
      }
      if (filesystemBindings.has(path.node.object?.name) ||
          (path.node.object.type === "Identifier" && path.node.object.name === "process")) {
        if (["readFile", "readFileSync", "writeFile", "writeFileSync", "open", "openSync",
             "stat", "statSync", "unlink", "unlinkSync", "rm", "rmSync"].includes(name)) {
          addSideEffect("filesystem", `${name}()`, path.node, "top-level filesystem operation");
        }
      }
    },
    CallExpression(path) {
      if (path.getFunctionParent()) return;
      const callee = path.node.callee;
      if (callee.type === "Identifier") {
        if (["readFile", "readFileSync", "writeFile", "writeFileSync", "open", "openSync",
             "stat", "statSync", "unlink", "unlinkSync", "rm", "rmSync"].includes(callee.name)) {
          addSideEffect("filesystem", `${callee.name}()`, path.node, "top-level filesystem operation");
        }
        if (["exec", "execSync", "execFile", "execFileSync", "spawn", "spawnSync", "fork"].includes(callee.name)) {
          addSideEffect("child_process", `${callee.name}()`, path.node, "top-level child process invocation");
        }
      }
      if (callee.type === "MemberExpression") {
        const objectName = callee.object.type === "Identifier" ? callee.object.name : null;
        const operation = propertyName(callee);
        if (callee.object.type === "CallExpression" &&
            callee.object.callee.type === "Identifier" &&
            callee.object.callee.name === "require") {
          const argument = callee.object.arguments[0];
          const required = argument?.type === "StringLiteral" ? argument.value.replace(/^node:/, "") : null;
          if (required === "child_process" &&
              ["exec", "execSync", "execFile", "execFileSync", "spawn", "spawnSync", "fork"].includes(operation)) {
            addSideEffect("child_process", `${operation}()`, path.node, "top-level child process invocation");
          }
        }
        if (filesystemBindings.has(objectName) &&
            ["readFile", "readFileSync", "writeFile", "writeFileSync", "open", "openSync",
             "stat", "statSync", "unlink", "unlinkSync", "rm", "rmSync"].includes(operation)) {
          addSideEffect("filesystem", `${operation}()`, path.node, "top-level filesystem operation");
        }
        if (processBindings.has(objectName) &&
            ["exec", "execSync", "execFile", "execFileSync", "spawn", "spawnSync", "fork"].includes(operation)) {
          addSideEffect("child_process", `${operation}()`, path.node, "top-level child process invocation");
        }
      }
    }
  });

  for (const record of functionRecords) {
    record.edges.sort((left, right) => (left.line || 0) - (right.line || 0));
  }

  function noteSourceVariables(expressionPath, variableName) {
    for (const node of sourceNodes(expressionPath.node)) {
      const source = sourceRecordsByNode.get(node);
      if (source && !source.variable) source.variable = variableName;
    }
  }

  let changed = true;
  while (changed) {
    changed = false;
    traverse(ast, {
      VariableDeclarator(path) {
        if (!path.get("id").isIdentifier() || !path.node.init) return;
        const name = path.node.id.name;
        noteSourceVariables(path.get("init"), name);
        const binding = path.scope.getBinding(name);
        for (const flow of flowsFor(path.get("init")).values()) {
          if (addBindingFlow(binding, flow)) changed = true;
        }
      },
      AssignmentExpression(path) {
        if (!path.get("left").isIdentifier()) return;
        const binding = path.scope.getBinding(path.node.left.name);
        for (const flow of flowsFor(path.get("right")).values()) {
          if (addBindingFlow(binding, flow)) changed = true;
        }
      },
      CallExpression(path) {
        const targets = resolveTargets(path.get("callee"));
        for (const target of targets) {
          const params = target.path.get("params");
          const args = path.get("arguments");
          for (let index = 0; index < params.length && index < args.length; index += 1) {
            if (!params[index].isIdentifier()) continue;
            const binding = target.path.scope.getBinding(params[index].node.name);
            for (const flow of flowsFor(args[index]).values()) {
              if (addBindingFlow(binding, flow)) changed = true;
            }
          }
        }
      },
      ReturnStatement(path) {
        if (!path.node.argument) return;
        const record = recordForPath(path.getFunctionParent());
        if (!record) return;
        const flows = returnFlows.get(record);
        for (const flow of flowsFor(path.get("argument")).values()) {
          if (addShortestFlow(flows, flow.source, flow.variables)) changed = true;
        }
      }
    });
  }

  function findEntryPath(target) {
    if (!target) return { entrypoint: "<module>", reason: "module-execution", calls: [] };
    const queue = entrypoints.map((entry) => ({
      record: entry.record,
      entrypoint: entry.record.name,
      reason: entry.reason,
      calls: []
    }));
    const visited = new Set();
    while (queue.length) {
      const current = queue.shift();
      if (current.record === target) return current;
      if (visited.has(current.record)) continue;
      visited.add(current.record);
      for (const edge of current.record.edges) {
        if (visited.has(edge.to)) continue;
        queue.push({
          record: edge.to,
          entrypoint: current.entrypoint,
          reason: current.reason,
          calls: [...current.calls, {
            caller: current.record.name,
            callee: edge.to.name,
            line: edge.line,
            kind: edge.kind
          }]
        });
      }
    }
    return null;
  }

  const sinks = [];
  const functionAt = (path) => recordForPath(path.getFunctionParent());
  const addSink = (path, name, valuePath) => {
    const flows = [...flowsFor(valuePath).values()];
    const record = functionAt(path);
    const entryPath = findEntryPath(record);
    const classification = flows.length
      ? entryPath ? "Potentially Reachable" : "Unreachable"
      : null;
    const line = path.node.loc?.start.line || null;
    const column = path.node.loc ? path.node.loc.start.column + 1 : null;
    const endColumn = path.node.loc?.end.line === line
      ? path.node.loc.end.column + 1
      : null;
    const traces = flows.map((flow) => ({
      source: {
        name: flow.source.name,
        line: flow.source.line,
        column: flow.source.column,
        variable: flow.source.variable
      },
      dataFlow: [...new Set([
        flow.source.variable || flow.source.name,
        ...flow.variables,
        `${name}@${line}`
      ])],
      entrypoint: entryPath?.entrypoint || null,
      entrypointReason: entryPath?.reason || null,
      calls: entryPath?.calls || []
    }));
    const findingId = flows.length
      ? crypto.createHash("sha256")
        .update(`${filePath}\0${name}\0${line}\0${column}\0${flows.map((flow) => flow.source.id).sort().join(",")}`)
        .digest("hex").slice(0, 20)
      : null;
    sinks.push({
      findingId,
      name,
      line,
      column,
      endColumn,
      reachable: classification === "Potentially Reachable",
      classification,
      function: record?.name || "<module>",
      variable: flows[0]?.variables[0] || flows[0]?.source.variable || null,
      sources: traces.map((trace) => trace.source),
      traces,
      trace: traces[0] || null
    });
  };

  traverse(ast, {
    AssignmentExpression(path) {
      const left = path.node.left;
      if (left.type !== "MemberExpression" || !SINK_PROPERTIES.has(propertyName(left))) return;
      addSink(path, propertyName(left), path.get("right"));
    },
    CallExpression(path) {
      const callee = path.node.callee;
      if (callee.type === "Identifier" && callee.name === "eval") {
        const argument = path.get("arguments")[0];
        if (argument) addSink(path, "eval()", argument);
      } else if (
        callee.type === "MemberExpression" &&
        callee.object.type === "Identifier" &&
        callee.object.name === "document" &&
        propertyName(callee) === "write"
      ) {
        for (const argument of path.get("arguments")) addSink(path, "document.write()", argument);
      } else if (callee.type === "MemberExpression" &&
          propertyName(callee) === "insertAdjacentHTML") {
        const argument = path.get("arguments")[1];
        if (argument) addSink(path, "insertAdjacentHTML()", argument);
      } else if (callee.type === "MemberExpression" &&
          propertyName(callee) === "setAttribute") {
        const [name, value] = path.get("arguments");
        const attribute = name?.node.type === "StringLiteral" ? name.node.value.toLowerCase() : "";
        if (value && (/^on[a-z]+$/.test(attribute) || attribute === "srcdoc")) {
          addSink(path, `setAttribute(${attribute})`, value);
        }
      } else if (callee.type === "Identifier" && callee.name === "Function") {
        const argumentsList = path.get("arguments");
        const body = argumentsList[argumentsList.length - 1];
        if (body) addSink(path, "Function()", body);
      } else if (
        (callee.type === "Identifier" && ["setTimeout", "setInterval"].includes(callee.name)) ||
        (callee.type === "MemberExpression" &&
          ["setTimeout", "setInterval"].includes(propertyName(callee)))
      ) {
        const callback = path.get("arguments")[0];
        if (callback && !callback.isFunctionExpression() && !callback.isArrowFunctionExpression()) {
          addSink(path, `${propertyName(callee) || callee.name}()`, callback);
        }
      } else if (
        (callee.type === "Identifier" && ["exec", "execSync", "unserialize"].includes(callee.name)) ||
        (callee.type === "MemberExpression" &&
          ((callee.object.type === "Identifier" && callee.object.name === "child_process" &&
            ["exec", "execSync"].includes(propertyName(callee))) ||
           (callee.object.type === "Identifier" && callee.object.name === "vm" &&
            /^runIn/.test(propertyName(callee) || "")) ||
           propertyName(callee) === "unserialize"))
      ) {
        const argument = path.get("arguments")[0];
        if (argument) {
          const name = callee.type === "Identifier" ? callee.name : propertyName(callee);
          addSink(path, `${name}()`, argument);
        }
      }
    },
    NewExpression(path) {
      const callee = path.node.callee;
      if (callee.type !== "Identifier" || callee.name !== "Function") return;
      const argumentsList = path.get("arguments");
      const body = argumentsList[argumentsList.length - 1];
      if (body) addSink(path, "new Function()", body);
    }
  });

  const findings = sinks.filter((sink) => sink.classification);
  const result = {
    filePath,
    sources: [...sourceRecords.values()].map(({ name, variable, line, column }) => ({
      name, variable, line, column
    })),
    sinks,
    findings,
    side_effects: sideEffects,
    exported_api: exportedApi,
    callGraph: {
      entrypoints: entrypoints.map((entry) => ({
        function: entry.record.name,
        reason: entry.reason,
        line: entry.line
      })),
      functions: functionRecords.map((record) => ({
        name: record.name,
        line: record.node.loc?.start.line || null,
        calls: record.edges.map((edge) => ({
          function: edge.to.name,
          line: edge.line,
          kind: edge.kind
        }))
      }))
    }
  };
  return withSummary(result);
}

function withSummary(analysis) {
  const counts = {
    "Confirmed Reachable": 0,
    "Potentially Reachable": 0,
    Unreachable: 0
  };
  for (const finding of analysis.findings) counts[finding.classification] += 1;
  return {
    ...analysis,
    summary: {
      totalSources: analysis.sources.length,
      totalSinks: analysis.sinks.length,
      totalFlows: analysis.findings.length,
      confirmedReachable: counts["Confirmed Reachable"],
      potentiallyReachable: counts["Potentially Reachable"],
      unreachable: counts.Unreachable,
      potentialFlows: counts["Confirmed Reachable"] + counts["Potentially Reachable"]
    }
  };
}

function analyzeFile(filePath) {
  const code = fs.readFileSync(filePath, "utf8");
  return analyzeSource(code, { filePath });
}

function correlateRuntimeEvidence(analysis, observations = []) {
  const findings = analysis.findings.map((finding) => {
    const matchingEvidence = observations.filter((observation) =>
      (observation.findingId && observation.findingId === finding.findingId) ||
      (observation.sink === finding.name &&
        observation.line === finding.line &&
        (observation.column === undefined ||
          (observation.column >= finding.column &&
            (finding.endColumn === null || finding.endColumn === undefined ||
              observation.column <= finding.endColumn))))
    );
    const confirmedEvidence = matchingEvidence.filter((observation) =>
      observation.executed === true && observation.taintedValueObserved === true
    );
    return {
      ...finding,
      classification: confirmedEvidence.length
        ? "Confirmed Reachable"
        : finding.classification,
      runtimeEvidence: confirmedEvidence
    };
  });
  const findingById = new Map(findings.map((finding) => [finding.findingId, finding]));
  const sinks = analysis.sinks.map((sink) => {
    const finding = sink.findingId ? findingById.get(sink.findingId) : null;
    return finding ? { ...sink, ...finding } : sink;
  });
  return withSummary({ ...analysis, findings, sinks });
}

function printAnalysis(filePath) {
  const analysis = analyzeFile(filePath);
  console.log("\nPROOFLOCK AST REACHABILITY ANALYSIS");
  console.log("===================================");
  console.log(JSON.stringify({
    summary: analysis.summary,
    findings: analysis.findings.map((finding) => ({
      findingId: finding.findingId,
      sink: finding.name,
      line: finding.line,
      classification: finding.classification,
      traces: finding.traces
    })),
    callGraph: analysis.callGraph
  }, null, 2));
}

module.exports = {
  analyze: analyzeFile,
  analyzeFile,
  analyzeSource,
  correlateRuntimeEvidence,
  printAnalysis
};

if (require.main === module) {
  const filePath = process.argv[2];
  if (!filePath) {
    console.error("Usage: node ast-engine/Parser.js <file>");
    process.exitCode = 1;
  } else {
    printAnalysis(filePath);
  }
}
