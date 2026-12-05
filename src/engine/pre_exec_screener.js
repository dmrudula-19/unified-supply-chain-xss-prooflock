const fs = require("node:fs");
const path = require("node:path");
const zlib = require("node:zlib");

const NATIVE_MARKERS = ["binding.gyp", "CMakeLists.txt", "extconf.rb"];
const PERSISTENCE_PATHS = [
  /^\.vscode(?:[\\/]|$)/i,
  /^\.cursor(?:[\\/]|$)/i,
  /^\.claude(?:[\\/]|$)/i,
  /^\.github[\\/]workflows(?:[\\/]|$)/i
];

function walkFiles(root, options = {}) {
  const output = [];
  if (!fs.existsSync(root)) return output;
  const maxFiles = options.maxFiles || 20000;
  const directories = [root];
  while (directories.length && output.length < maxFiles) {
    const directory = directories.pop();
    const entries = fs.readdirSync(directory, { withFileTypes: true });
    for (const entry of entries) {
      if (output.length >= maxFiles) break;
      if (entry.isSymbolicLink()) continue;
      const entryPath = path.join(directory, entry.name);
      if (entry.isDirectory()) directories.push(entryPath);
      else if (entry.isFile()) output.push(entryPath);
    }
  }
  return output;
}

function scanTarball(tarballPath) {
  if (!fs.existsSync(tarballPath)) {
    return { status: "UNAVAILABLE", tarball: tarballPath, findings: [] };
  }
  const decompressed = zlib.gunzipSync(fs.readFileSync(tarballPath));
  const names = [];
  for (let offset = 0; offset + 512 <= decompressed.length;) {
    const header = decompressed.subarray(offset, offset + 512);
    if (header.every((byte) => byte === 0)) break;
    let name = "";
    for (let index = 0; index < 100 && header[index] !== 0; index += 1) {
      name += String.fromCharCode(header[index]);
    }
    if (name) names.push(name.replace(/\\/g, "/").replace(/^\.?\//, ""));
    const sizeText = header.subarray(124, 136).toString("ascii").replace(/\0.*$/, "").trim();
    const size = /^[0-7]+$/.test(sizeText) ? parseInt(sizeText, 8) : 0;
    offset += 512 + Math.ceil(size / 512) * 512;
  }

  const findings = [];
  for (const marker of NATIVE_MARKERS) {
    const match = names.find((name) => name.split("/").pop() === marker);
    if (match) findings.push({
      code: "native-build-file-in-tarball",
      package: path.basename(tarballPath),
      file: match,
      severity: "HIGH"
    });
  }
  for (const name of names) {
    if (/\.pth$/i.test(name)) {
      findings.push({
        code: "python-pth-in-tarball",
        package: path.basename(tarballPath),
        file: name,
        severity: "HIGH"
      });
    }
  }
  return {
    status: findings.length ? "QUARANTINE" : "CLEARED",
    tarball: tarballPath,
    findings
  };
}

function declaresNativeAddon(manifest) {
  return manifest.gypfile === true ||
    manifest.binding_gyp === true ||
    /node-gyp|node-gyp-build|prebuild|cmake-js/.test(
      JSON.stringify(manifest.scripts || {})
    );
}

function manifestForFile(root, filePath) {
  let directory = path.dirname(filePath);
  while (directory === root || directory.startsWith(`${root}${path.sep}`)) {
    const manifestPath = path.join(directory, "package.json");
    if (fs.existsSync(manifestPath)) {
      try {
        return JSON.parse(fs.readFileSync(manifestPath, "utf8"));
      } catch (error) {
        return {};
      }
    }
    if (directory === root) break;
    directory = path.dirname(directory);
  }
  return {};
}

function scanProject(projectDirectory, options = {}) {
  const root = path.resolve(projectDirectory);
  const manifestPath = path.join(root, "package.json");
  const findings = [];
  if (!fs.existsSync(manifestPath)) {
    return { status: "ERROR", findings: [{ code: "package-json-not-found", severity: "HIGH" }], scannedFiles: 0 };
  }
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  const rootLegitimateNativeAddon = declaresNativeAddon(manifest);
  const files = walkFiles(root, options);

  for (const filePath of files) {
    const relative = path.relative(root, filePath).replace(/\\/g, "/");
    const basename = path.basename(filePath);

    if (options.includePersistence !== false &&
        PERSISTENCE_PATHS.some((pattern) => pattern.test(relative))) {
      findings.push({
        code: "persistence-path-target",
        file: relative,
        severity: "HIGH"
      });
    }
    if (/\.pth$/i.test(basename)) {
      findings.push({
        code: "python-pth-file",
        file: relative,
        severity: "HIGH"
      });
    }
    const nearbyManifest = manifestForFile(root, filePath);
    const legitimateNativeAddon = filePath === path.join(root, basename)
      ? rootLegitimateNativeAddon
      : declaresNativeAddon(nearbyManifest);
    if (!legitimateNativeAddon && NATIVE_MARKERS.includes(basename)) {
      findings.push({
        code: "native-build-file-undocumented",
        file: relative,
        severity: "HIGH"
      });
    }
  }

  for (const tarballPath of options.tarballs || []) {
    const tarball = scanTarball(tarballPath);
    findings.push(...tarball.findings);
  }
  return {
    status: findings.length ? "QUARANTINE" : "CLEARED",
    findings,
    scannedFiles: files.length
  };
}

module.exports = {
  NATIVE_MARKERS,
  PERSISTENCE_PATHS,
  scanProject,
  scanTarball,
  walkFiles
};
