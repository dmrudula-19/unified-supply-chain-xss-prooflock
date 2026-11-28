const DEFAULT_TIMEOUT_MS = 10000;

function releaseTimestamps(timeEntries) {
  return Object.entries(timeEntries)
    .filter(([version, timestamp]) =>
      !["created", "modified", "unpublished"].includes(version) &&
      Number.isFinite(Date.parse(timestamp))
    )
    .map(([, timestamp]) => Date.parse(timestamp))
    .sort((left, right) => left - right);
}

function calculateReleaseSpike(timestamps, now, options = {}) {
  const recentWindowDays = options.recentWindowDays || 7;
  const baselineWindowDays = options.baselineWindowDays || 23;
  const minimumRecentReleases = options.minimumRecentReleases || 10;
  const spikeFactor = options.spikeFactor || 3;
  const recentStart = now - recentWindowDays * 86400000;
  const baselineStart = now - (recentWindowDays + baselineWindowDays) * 86400000;
  const recentCount = timestamps.filter((timestamp) => timestamp >= recentStart && timestamp <= now).length;
  const baselineCount = timestamps.filter((timestamp) =>
    timestamp >= baselineStart && timestamp < recentStart
  ).length;
  const expectedRecentCount = baselineCount * (recentWindowDays / baselineWindowDays);
  const rapidReleaseSpike = recentCount >= minimumRecentReleases &&
    (baselineCount === 0 || recentCount >= expectedRecentCount * spikeFactor);

  return {
    recentWindowDays,
    recentReleaseCount: recentCount,
    baselineWindowDays,
    baselineReleaseCount: baselineCount,
    rapidReleaseSpike
  };
}

async function checkRegistryMetadata(packageName, options = {}) {
  if (typeof packageName !== "string" || !packageName.trim()) {
    throw new TypeError("packageName must be a non-empty package name.");
  }

  const fetchImpl = options.fetchImpl || globalThis.fetch;
  if (typeof fetchImpl !== "function") {
    throw new Error("A Fetch API implementation is required to query npm metadata.");
  }

  const url = `https://registry.npmjs.org/${encodeURIComponent(packageName)}`;
  const attempts = Number.isInteger(options.retries) ? Math.max(1, options.retries + 1) : 3;
  let lastError;

  for (let attempt = 0; attempt < attempts; attempt += 1) {
    const controller = new AbortController();
    const timeout = setTimeout(
      () => controller.abort(new Error("npm registry request timed out")),
      options.timeoutMs || DEFAULT_TIMEOUT_MS
    );
    if (typeof timeout.unref === "function") timeout.unref();

    try {
      const response = await fetchImpl(url, {
        headers: { Accept: "application/json" },
        signal: controller.signal
      });
      clearTimeout(timeout);
      if (response.status === 404) {
        return { package: packageName, status: "NOT_FOUND", risk: "UNKNOWN", flags: ["Package not found in npm registry"] };
      }
      if (!response.ok) {
        lastError = new Error(`npm registry returned HTTP ${response.status}`);
        if (attempt < attempts - 1) continue;
        return {
          package: packageName,
          status: "REGISTRY_ERROR",
          risk: "UNKNOWN",
          error: lastError.message
        };
      }

      const data = await response.json();
      const timeEntries = data.time || {};
      const createdAt = Date.parse(timeEntries.created);
      if (!Number.isFinite(createdAt)) {
        return {
          package: packageName,
          status: "INVALID_METADATA",
          risk: "UNKNOWN",
          error: "npm metadata did not contain a valid package creation timestamp."
        };
      }
      const now = options.now ?? Date.now();
      const ageInDays = Math.max(0, (now - createdAt) / 86400000);
      const maintainers = Array.isArray(data.maintainers) ? data.maintainers : [];
      const timestamps = releaseTimestamps(timeEntries);
      const releaseSpike = calculateReleaseSpike(timestamps, now, options);
      const flags = [];
      let risk = "LOW";

      if (maintainers.length <= 1) {
        risk = "MEDIUM";
        flags.push("Single maintainer dependency risk");
      }
      if (ageInDays < (options.newPackageAgeDays || 30)) {
        risk = "HIGH";
        flags.push("Newly created package (age anomaly)");
      }
      if (releaseSpike.rapidReleaseSpike) {
        risk = "HIGH";
        flags.push("Rapid release spike detected");
      }

      return {
        package: packageName,
        status: "AUDITED",
        totalVersions: timestamps.length,
        maintainerCount: maintainers.length,
        packageAgeDays: Math.floor(ageInDays),
        ...releaseSpike,
        risk,
        flags
      };
    } catch (error) {
      clearTimeout(timeout);
      lastError = error;
      if (attempt < attempts - 1) continue;
    }
  }

  return {
    package: packageName,
    status: "REGISTRY_ERROR",
    risk: "UNKNOWN",
    error: lastError?.message || "npm registry request failed"
  };
}

module.exports = { checkRegistryMetadata, calculateReleaseSpike };
