async function requestJson(url, options = {}) {
  const res = await fetch(url, { cache: "no-store", ...options });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
  return data;
}

export function fetchDashboard() {
  return requestJson("/api/dashboard");
}

export function runAstAnalysis(target) {
  return requestJson("/api/ast/analyze", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ target })
  });
}

export function runRegressionSuite() {
  return requestJson("/api/tests/run", { method: "POST" });
}

export function runSandboxTarget(target) {
  return requestJson("/api/sandbox/run", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ target })
  });
}

export function runSupplyChain(project) {
  return requestJson("/api/supply-chain/run", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ project })
  });
}