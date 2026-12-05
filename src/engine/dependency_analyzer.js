const fs = require("fs");
const path = require("path");
const semver = require("semver");
const YAML = require("yaml");
const { scanProject } = require("./pre_exec_screener.js");

const LOCKFILES = [
  { name: "pnpm-lock.yaml", type: "pnpm" },
  { name: "npm-shrinkwrap.json", type: "npm" },
  { name: "package-lock.json", type: "npm" }
];

function isIntegrityValid(integrity) {
  if (typeof integrity !== "string" || !integrity.trim()) return false;
  const digestLengths = { sha1: 20, sha256: 32, sha384: 48, sha512: 64 };
  return integrity.trim().split(/\s+/).some((token) => {
    const match = token.match(/^(sha1|sha256|sha384|sha512)-([A-Za-z0-9+/]+={0,2})$/);
    if (!match) return false;
    const digest = Buffer.from(match[2], "base64");
    return digest.length === digestLengths[match[1]] &&
      digest.toString("base64") === match[2];
  });
}

function npmPackageName(packagePath, packageInfo) {
  if (typeof packageInfo.name === "string") return packageInfo.name;
  const marker = "node_modules/";
  const index = packagePath.lastIndexOf(marker);
  return index < 0 ? packagePath : packagePath.slice(index + marker.length);
}

function parseNpmLock(lock) {
  const packages = [];
  if (lock.packages && typeof lock.packages === "object") {
    for (const [packagePath, info] of Object.entries(lock.packages)) {
      if (!packagePath || !info || info.link) continue;
      packages.push({
        name: npmPackageName(packagePath, info),
        version: info.version || null,
        resolved: info.resolved || null,
        integrity: info.integrity || null,
        packagePath
      });
    }
  } else {
    const visit = (dependencies, prefix = "") => {
      for (const [name, info] of Object.entries(dependencies || {})) {
        const packagePath = `${prefix}node_modules/${name}`;
        packages.push({
          name,
          version: info.version || null,
          resolved: info.resolved || null,
          integrity: info.integrity || null,
          packagePath
        });
        visit(info.dependencies, `${packagePath}/`);
      }
    };
    visit(lock.dependencies);
  }
  return {
    packages,
    root: lock.packages?.[""] || null,
    legacyDependencies: lock.packages ? null : lock.dependencies || {},
    lockfileVersion: lock.lockfileVersion || 1
  };
}

function packageNameFromPnpmKey(key, info) {
  if (info.name) return info.name;
  const normalized = key.replace(/^\/+/, "");
  const slash = normalized.indexOf("/");
  const delimiter = normalized.startsWith("@")
    ? normalized.indexOf("@", slash + 1)
    : normalized.indexOf("@");
  if (delimiter > 0) return normalized.slice(0, delimiter);
  const oldFormat = normalized.match(/^(@[^/]+\/[^/]+|[^/]+)\/([^/]+)/);
  return oldFormat ? oldFormat[1] : normalized;
}

function versionFromPnpmKey(key, info) {
  if (info.version) return info.version;
  const normalized = key.replace(/^\/+/, "");
  const slash = normalized.indexOf("/");
  const delimiter = normalized.startsWith("@")
    ? normalized.indexOf("@", slash + 1)
    : normalized.indexOf("@");
  const candidate = delimiter > 0 ? normalized.slice(delimiter + 1) : normalized.split("/").pop();
  const match = candidate.match(/^(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)/);
  return match ? match[1] : null;
}

function parsePnpmLock(lock) {
  const sourcePackages = lock.packages || {};
  const snapshots = lock.snapshots || {};
  const packages = Object.entries(sourcePackages).map(([packagePath, info = {}]) => {
    const snapshot = snapshots[packagePath] || {};
    return {
      name: packageNameFromPnpmKey(packagePath, info),
      version: versionFromPnpmKey(packagePath, info),
      resolved: info.resolution?.tarball || null,
      integrity: info.resolution?.integrity || info.integrity || null,
      packagePath
    };
  });
  return {
    packages,
    root: lock.importers?.["."] || null,
    lockfileVersion: lock.lockfileVersion || null
  };
}

function collectManifestDependencies(manifest) {
  return {
    ...(manifest.dependencies || {}),
    ...(manifest.devDependencies || {}),
    ...(manifest.optionalDependencies || {}),
    ...(manifest.peerDependencies || {})
  };
}

function findLockfileFindings(parsed, manifestDependencies, lockType) {
  const findings = [];
  const packages = parsed.packages;

  for (const pkg of packages) {
    const localPackage = /^(?:file:|link:|workspace:|git\+|git:\/\/)/i.test(pkg.packagePath);
    const registryResolved = pkg.version && !localPackage &&
      (!pkg.resolved || /^https:\/\//i.test(pkg.resolved));
    if (registryResolved && !isIntegrityValid(pkg.integrity)) {
      findings.push({
        code: "missing-or-invalid-integrity",
        package: pkg.name,
        lockPath: pkg.packagePath,
        severity: "HIGH"
      });
    }
    if (typeof pkg.resolved === "string" && /^http:\/\//i.test(pkg.resolved)) {
      findings.push({
        code: "insecure-resolved-url",
        package: pkg.name,
        lockPath: pkg.packagePath,
        severity: "HIGH"
      });
    }
    if (typeof pkg.resolved === "string" && /^(git\+|git:\/\/|file:)/i.test(pkg.resolved)) {
      findings.push({
        code: "non-registry-source",
        package: pkg.name,
        lockPath: pkg.packagePath,
        severity: "HIGH"
      });
    }
  }

  const rootDependencies = lockType === "pnpm"
    ? {
        ...(parsed.root?.dependencies || {}),
        ...(parsed.root?.devDependencies || {}),
        ...(parsed.root?.optionalDependencies || {}),
        ...(parsed.root?.peerDependencies || {})
      }
    : {
        ...(parsed.root?.dependencies || {}),
        ...(parsed.root?.devDependencies || {}),
        ...(parsed.root?.optionalDependencies || {}),
        ...(parsed.root?.peerDependencies || {})
      };

  for (const [name, specifier] of Object.entries(manifestDependencies)) {
    const lockRoot = rootDependencies[name];
    const legacyLockEntry = parsed.legacyDependencies?.[name];
    if (!lockRoot && !legacyLockEntry) {
      findings.push({ code: "dependency-missing-from-lockfile", package: name, severity: "HIGH" });
      continue;
    }
    const lockedSpecifier = !lockRoot ? null : typeof lockRoot === "string"
      ? lockRoot
      : lockRoot.specifier || lockRoot.version || null;
    if (lockedSpecifier && lockedSpecifier !== specifier) {
      findings.push({
        code: "manifest-lock-specifier-mismatch",
        package: name,
        manifestSpecifier: specifier,
        lockSpecifier: lockedSpecifier,
        severity: "HIGH"
      });
    }

    const aliasMatch = typeof specifier === "string" && specifier.startsWith("npm:");
    const range = aliasMatch ? specifier.slice(specifier.lastIndexOf("@") + 1) : specifier;
    const matchingVersion = packages.some((pkg) =>
      pkg.name === (aliasMatch ? specifier.slice(4, specifier.lastIndexOf("@")) : name) &&
      pkg.version && typeof range === "string" && semver.validRange(range) &&
      semver.satisfies(pkg.version, range)
    );
    if (!matchingVersion && typeof specifier === "string" &&
        !specifier.startsWith("file:") && !specifier.startsWith("workspace:")) {
      findings.push({
        code: "locked-version-does-not-satisfy-manifest",
        package: name,
        manifestSpecifier: specifier,
        severity: "HIGH"
      });
    }
  }

  return findings;
}

function resolveDirectDependencies(manifestDependencies, parsed) {
  return Object.entries(manifestDependencies).map(([name, specifier]) => {
    const aliasMatch = typeof specifier === "string" && specifier.startsWith("npm:");
    const actualName = aliasMatch ? specifier.slice(4, specifier.lastIndexOf("@")) : name;
    const range = aliasMatch ? specifier.slice(specifier.lastIndexOf("@") + 1) : specifier;
    const match = parsed.packages.find((pkg) =>
      pkg.name === actualName && pkg.version && typeof range === "string" &&
      semver.validRange(range) && semver.satisfies(pkg.version, range)
    );
    return {
      name,
      specifier,
      lockedVersion: match ? match.version : null,
      resolved: match ? match.resolved : null,
      integrity: match ? match.integrity : null
    };
  });
}

function isRegistryPackage(packagePath, resolved, lockType) {
  if (lockType === "npm" && !packagePath.includes("node_modules/")) return false;
  const localSource = /^(?:file|link|workspace|git)(?:\+|:|\/)/i;
  return !localSource.test(packagePath) &&
    !(typeof resolved === "string" && localSource.test(resolved));
}

function auditVersionSpecifiers(manifestDependencies) {
  return Object.entries(manifestDependencies).map(([name, specifier]) => {
    const flags = [];
    let risk = "LOW";
    const version = typeof specifier === "string" && specifier.startsWith("npm:")
      ? specifier.slice(specifier.lastIndexOf("@") + 1)
      : specifier;
    if (typeof version !== "string" || !semver.validRange(version)) {
      flags.push("Invalid or unsupported dependency version specifier");
      risk = "HIGH";
    } else if (version.includes("*") || version.includes("x") || version.startsWith(">")) {
      flags.push("Loose or floating version range detected");
      risk = "MEDIUM";
    }
    if (typeof specifier === "string" &&
        /^(git\+|git:\/\/|https?:\/\/|file:)/i.test(specifier)) {
      flags.push("Non-registry dependency source");
      risk = "HIGH";
    }
    return { package: name, version: specifier, risk, flags };
  });
}

function analyzeProject(projectDirectory) {
  const manifestPath = path.join(projectDirectory, "package.json");
  if (!fs.existsSync(manifestPath)) {
    return { status: "ERROR", error: `package.json not found in ${projectDirectory}` };
  }

  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  const dependencies = collectManifestDependencies(manifest);
  const foundLockfiles = LOCKFILES.filter(({ name }) => fs.existsSync(path.join(projectDirectory, name)));
  const lockReports = foundLockfiles.map(({ name, type }) => {
    const lockPath = path.join(projectDirectory, name);
    const raw = fs.readFileSync(lockPath, "utf8");
    const lock = type === "pnpm" ? YAML.parse(raw) : JSON.parse(raw);
    const parsed = type === "pnpm" ? parsePnpmLock(lock) : parseNpmLock(lock);
    const registryPackages = parsed.packages
      .filter((pkg) => pkg.name && isRegistryPackage(pkg.packagePath, pkg.resolved, type))
      .map(({ name, version, packagePath }) => ({ name, version, packagePath }));
    return {
      file: name,
      type,
      lockfileVersion: parsed.lockfileVersion,
      packageCount: parsed.packages.length,
      dependencyGraph: parsed.packages.map(({ name, version, packagePath }) => ({
        name,
        version,
        packagePath
      })),
      registryPackages,
      directDependencies: resolveDirectDependencies(dependencies, parsed),
      findings: findLockfileFindings(parsed, dependencies, type)
    };
  });

  if (!foundLockfiles.length) {
    lockReports.push({
      file: null,
      type: null,
      packageCount: 0,
      findings: [{ code: "lockfile-not-found", severity: "HIGH" }]
    });
  }
  if (foundLockfiles.length > 1) {
    lockReports.push({
      file: null,
      type: null,
      packageCount: 0,
      findings: [{ code: "multiple-lockfiles-present", files: foundLockfiles.map(({ name }) => name), severity: "MEDIUM" }]
    });
  }

  const findings = lockReports.flatMap((lockfile) =>
    lockfile.findings.map((finding) => ({ ...finding, lockfile: lockfile.file }))
  );
  const registryPackages = [...new Set(lockReports.flatMap((lockfile) =>
    (lockfile.registryPackages || []).map((pkg) => pkg.name)
  ))].sort();
  const dependencyGraph = lockReports.flatMap((lockfile) => lockfile.dependencyGraph || []);
  const versionAudit = auditVersionSpecifiers(dependencies);
  const preExec = scanProject(projectDirectory, { includePersistence: false });
  const findingsWithPreExec = [
    ...findings,
    ...preExec.findings.map((finding) => ({ ...finding, source: "pre-exec-screener" }))
  ];
  return {
    status: findingsWithPreExec.some((finding) => finding.severity === "HIGH") ? "RISK_FOUND" : "AUDITED",
    projectName: manifest.name || path.basename(projectDirectory),
    auditTimestamp: new Date().toISOString(),
    totalDependencies: Object.keys(dependencies).length,
    dependencies: Object.entries(dependencies).map(([name, specifier]) => ({ name, specifier })),
    registryPackages,
    dependencyGraph,
    directDependencies: lockReports.find((lockfile) => lockfile.directDependencies)?.directDependencies || [],
    versionAudit,
    lockfiles: lockReports,
    findings: findingsWithPreExec,
    preExec
  };
}

function analyzeManifest(packageJsonPath) {
  return analyzeProject(path.dirname(path.resolve(packageJsonPath)));
}

module.exports = {
  analyzeManifest,
  analyzeProject,
  parseNpmLock,
  parsePnpmLock,
  isIntegrityValid,
  resolveDirectDependencies
};
