# unified-supply-chain-xss-prooflock
Research pipeline for unified supply-chain security and XSS ProofLock verification

## Local XSS verification

`npm test` includes loopback-only Playwright replay cases for reflected, stored, and DOM XSS in `tests/xss_vectors.spec.js`. The testbed binds to an ephemeral `127.0.0.1` port, uses an in-memory store for the stored-XSS round trip, and never accepts a remote target. Each case records the executed payload, DOM snapshot, console events, network request/response details, and a screenshot under `telemetry_artifacts/`.

An optional DVWA lab is defined in `tests/testbed/compose.dvwa.yml`. On Windows PowerShell, start it with:

```powershell
.\scripts\setup-dvwa.ps1
```

The script writes random local-only credentials to the Git-ignored `.env.dvwa`, starts the containers, and waits for the DVWA setup page. Visit `http://127.0.0.1:4280/setup.php` and initialize the database manually, or use `.\scripts\setup-dvwa.ps1 -InitializeDatabase` to submit DVWA's create/reset form automatically. **That option resets the DVWA database.** Stop the containers with `.\scripts\setup-dvwa.ps1 -Down`; add `-RemoveData` to remove the disposable database volume. The web port is bound only to loopback, the database port is not published, and the Docker network is internal. Do not expose this intentionally vulnerable lab to a network or use real credentials/data. The automated Playwright tests use the deterministic local testbed; they do not target DVWA.

The benign regression suite checks that HTML escaping preserves the rendered text for Markdown, entity, dependency-string, safe-path, punctuation, quoted, Unicode, and HTML-looking inputs. `src/engine/patch_generator.js` generates syntax-aware mutations for direct `innerHTML`, `insertAdjacentHTML`, and inline event-handler assignments. It rejects unsupported code shapes rather than returning a generic patch; closed-loop tests re-analyze and verify supported DOM-sink mutations in Playwright.

Run `node src/stage4/proof_harness.js` for a loopback end-to-end proof that combines AST reachability, runtime sink correlation, generated remediation, and benign-input verification. It writes the structured result to `telemetry_artifacts/proof_evidence_record.json`, including DOM snapshots, console/network events, and before/after analysis.

## Comparative verification benchmarks

Run `npm run benchmark` to compare scanner-only, fix-only, and ProofLock closed-loop workflows against the local benchmark applications in `tests/benchmark_apps/`. Each run writes a detailed report under `artifacts/benchmarks/` and appends its SHA-256 digest to `artifacts/benchmark-ledger.jsonl`. Run `npm run verify:benchmark` to verify every report digest and the cross-run hash chain. CI restores and saves the ledger plus its referenced reports between workflow runs.

The report defines Verified-Fix Rate (verified vulnerable-app fixes / vulnerable applications), False-Fix Rate (failed or unverified attempted fixes / attempted fixes), and Functional Regression Rate (failed benign-input checks / all benign-input checks after workflow changes). Rates are fractions from 0 to 1. Scanner-only fix-related rates are reported as `null` because that workflow makes no fixes. It also reports scanner detection/false positives, per-application elapsed time, per-workflow elapsed time, and total wall-clock pipeline time.

For an authenticated ledger, provide the same `PROOFLOCK_EVIDENCE_HMAC_KEY` when creating and verifying every record; keyed verification rejects unsigned entries. An existing unsigned ledger remains verifiable without a key. Without HMAC, SHA-256 chaining detects report edits and broken links but does not authenticate who created the evidence.

## Supply-chain ingestion and installation pipeline

Run `npm run supply-chain` to audit the project manifest and npm/pnpm lockfile, inspect npm registry age/maintainer/release activity once per unique locked package (including transitives), run a clean install in the Docker sandbox, and aggregate the policy decision. Local/workspace packages are excluded from npm registry lookups. The pipeline emits `stage1_telemetry.json` through `stage4_telemetry.json` and `final_report.json` under `artifacts/`. CI builds the restricted image from `Dockerfile.sandbox` before running the pipeline.

The dashboard's **Run pipeline** action runs the same four-tier checks against the selected repository or fixture project. Projects are offered only when they contain a `package.json` and a supported npm or pnpm lockfile; each run refreshes the tier artifacts, a run-specific summary, and dynamic telemetry.

The sandbox copies only `package.json` and the selected lockfile into a disposable workspace. Package retrieval runs with lifecycle scripts disabled; lifecycle scripts then run in a separate container with networking disabled. Containers use a read-only root filesystem, a writable per-run workspace, dropped capabilities, no-new-privileges, and CPU, memory, process, and time limits. Set `PROOFLOCK_SANDBOX_IMAGE` to use a prebuilt image. Set `PROOFLOCK_BLOCK_ON_HIGH_RISK=false` to allow high-risk findings without blocking; incomplete registry checks and failed sandbox runs still block.

Install-script telemetry instruments Node.js child-process, filesystem, and network APIs and samples container processes with `docker top`. These are not syscall-complete traces: native syscalls and non-Node file access are not individually attributed, and short-lived processes can be missed. Docker network isolation still blocks outbound access during lifecycle execution. A working Docker daemon is required to run the real sandbox.

Before installation, the pre-exec screener checks package manifests and installed package files for undocumented native-build markers (`binding.gyp`, `CMakeLists.txt`, `extconf.rb`), Python `.pth` files, and persistence targets under `.vscode/`, `.cursor/`, `.claude/`, and `.github/workflows/`. Dependency tarballs supplied to the screener are inspected as gzip-compressed POSIX tar archives. Lifecycle containers also mount synthetic `/tmp/canary/.env` and `/tmp/canary/.npmrc` files and inject dummy AWS/NPM values; exact canary reads and token transmissions are reported and blocked by the Node monitor.

## AST reachability and browser correlation

`src/ast-engine/Parser.js` parses JavaScript, JSX, and TypeScript and traces supported untrusted sources (`location.search/hash`, `document.URL/referrer`, and `req`/`request` query, body, and params) to `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `eval`, `Function`/`new Function`, string-based `setTimeout`/`setInterval`, `document.write`, event-handler/`srcdoc` `setAttribute`, `child_process.exec`, `vm.runIn*`, and `unserialize` sinks. It propagates taint through local variables, function parameters/returns, and a static call graph. Each flow includes source/sink locations, a data-flow trace, and the call path from a detected module call, export, or registered callback. Automatic remediation remains limited to supported patch shapes; other sink findings require manual review.

AST manifests include `side_effects` for top-level environment, filesystem, and child-process operations, while `exported_api` separately lists named, default, and CommonJS exports.

Static results are classified as **Potentially Reachable** when connected to a modeled entrypoint, or **Unreachable** when no such path is found. Static analysis alone does not claim runtime confirmation. `correlateRuntimeEvidence` promotes a matching finding to **Confirmed Reachable** only when Playwright observes the tainted value reaching that sink. `tests/closed_loop.spec.js` exercises this handoff against the local testbed; run `npm test` for the analyzer and browser-correlation tests. Reachability is bounded by the call-graph and source/sink patterns listed above, so unsupported dynamic dispatch or framework entrypoints may need additional modeling.

## Review-text quarantine and runtime capability drift

AST analysis reports include `textInspection`, which scans comments, directives, string literals, and template text for prompt-override phrases, invisible/bidi Unicode, high-entropy text, and long encoded blobs. Suspicious findings contain hashes and signal names rather than the original text. The associated `sanitizedSource` masks all comment and literal content while preserving executable code and template interpolations; it is for downstream review only and must not be executed. Run `npm run inspect:review-text -- <source-file>` for a standalone JSON report.

The bounded JavaScript child-process runner compares AST-derived expected process, filesystem, and network capabilities with instrumented Node API events and optional eBPF observations. It blocks unexpected operations through the instrumented Node process, but does not cover every Node API. A mismatch is reported as `DRIFT_DETECTED`; without a functioning observer, the result is `UNVERIFIED`, not a clean match. Native bindings and other OS-level bypasses are not covered by the Node guard. The eBPF collector requires Linux, `bpftrace`, suitable kernel tracepoints, and privileges. It observes only the target process (not descendants), may miss activity before attachment, and currently reports `execve`, `connect`, and write-mode `openat` events; it does not itself block syscalls. This child-process runner is **not** an OS/container sandbox and does not enforce network isolation. Lifecycle installation remains the separately restricted Docker workflow.

Each sandbox execution refreshes `artifacts/latest_dynamic_telemetry.json` with the executed relative target, runtime status, exit code, observed network attempts, available syscall traces, and canary evidence. Run the standalone runner with an explicit target, for example `node src/ast-engine/sandbox_test_runner.js src/ast-engine/Parser.js`; it does not select a default target. The supply-chain CLI also updates this record after its pipeline run. The dashboard refreshes telemetry every two seconds and immediately after a dashboard sandbox run.

The supply-chain report includes a dependency graph. Set `PROOFLOCK_BASELINE_REPORT` to a previous stage-1 or combined report to compare resolved package paths and versions; new dependency edges and version changes block the pipeline by default when a baseline is configured. Set `PROOFLOCK_ALLOW_NEW_DEPENDENCIES=true` or `PROOFLOCK_ALLOW_DEPENDENCY_CHANGES=true` only for reviewed changes. After scripts-disabled installation, lifecycle hooks are inventoried and suspicious hooks are quarantined before `npm rebuild`; hook command text is represented by a hash in telemetry. Hook inspection is heuristic and is not a substitute for reviewing package code.
