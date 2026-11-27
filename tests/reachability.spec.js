const { test, expect } = require("@playwright/test");
const {
  analyzeSource,
  correlateRuntimeEvidence
} = require("../src/ast-engine/Parser.js");

test("traces interprocedural flows and separates unreachable sink code", () => {
  const analysis = analyzeSource(`
    const input = location.search;
    function render(value) {
      const alias = value;
      document.getElementById("output").innerHTML = alias;
    }
    function main() {
      render(input);
    }
    main();
    function neverCalled() {
      eval(input);
    }
  `);

  const reachable = analysis.findings.find((finding) => finding.name === "innerHTML");
  const unreachable = analysis.findings.find((finding) => finding.name === "eval()");
  expect(reachable.classification).toBe("Potentially Reachable");
  expect(reachable.trace.entrypoint).toBe("main");
  expect(reachable.trace.calls.map((call) => call.callee)).toEqual(["render"]);
  expect(reachable.trace.dataFlow).toContain("alias");
  expect(unreachable.classification).toBe("Unreachable");
  expect(analysis.summary.potentialFlows).toBe(1);
  expect(analysis.summary.unreachable).toBe(1);
});

test("recognizes TypeScript request sources and registered callback entrypoints", () => {
  const analysis = analyzeSource(`
    type Request = { body: { message: string } };
    function handler(req: Request) {
      const message = req.body.message;
      document.write(message);
    }
    app.post("/submit", handler);
  `);

  expect(analysis.sources.some((source) => source.name === "req.body")).toBe(true);
  expect(analysis.findings[0].name).toBe("document.write()");
  expect(analysis.findings[0].classification).toBe("Potentially Reachable");
  expect(analysis.findings[0].trace.entrypointReason).toBe("registered-callback");
});

test("treats exported functions as potentially externally reachable", () => {
  const analysis = analyzeSource(`
    export function handleRequest(request) {
      eval(request.params.value);
    }
  `);

  expect(analysis.findings[0].classification).toBe("Potentially Reachable");
  expect(analysis.findings[0].trace.entrypointReason).toBe("export");
});

test("confirms a static finding only when matching runtime sink evidence is observed", () => {
  const analysis = analyzeSource(`
    const message = location.search;
    document.getElementById("output").innerHTML = message;
  `);
  const finding = analysis.findings[0];
  const correlated = correlateRuntimeEvidence(analysis, [{
    findingId: finding.findingId,
    sink: finding.name,
    line: finding.line,
    executed: true,
    taintedValueObserved: true
  }]);

  expect(correlated.findings[0].classification).toBe("Confirmed Reachable");
  expect(correlated.summary.confirmedReachable).toBe(1);
  expect(correlated.sinks[0].runtimeEvidence).toHaveLength(1);
});
