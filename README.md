# unified-supply-chain-xss-prooflock
Research pipeline for unified supply-chain security and XSS ProofLock verification

## Phase 1 local XSS verification

`npm test` includes loopback-only Playwright replay cases for reflected, stored, and DOM XSS in `tests/xss_vectors.spec.js`. The testbed binds to an ephemeral `127.0.0.1` port, uses an in-memory store for the stored-XSS round trip, and never accepts a remote target. Each case records the executed payload, DOM snapshot, console events, network request/response details, and a screenshot under `telemetry_artifacts/`.

An optional DVWA lab is defined in `tests/testbed/compose.dvwa.yml`. On Windows PowerShell, set disposable database passwords and start it with:

```powershell
$env:DVWA_DB_ROOT_PASSWORD = [guid]::NewGuid().ToString("N")
$env:DVWA_DB_PASSWORD = [guid]::NewGuid().ToString("N")
docker compose -f tests/testbed/compose.dvwa.yml up -d
```

Then visit `http://127.0.0.1:4280/setup.php` to initialize DVWA. The web port is bound only to loopback, the database port is not published, and the Docker network is internal. Do not expose this intentionally vulnerable lab to a network or use real credentials/data. Stop and remove its disposable database with `docker compose -f tests/testbed/compose.dvwa.yml down -v`. The automated tests use the deterministic local testbed; they do not target DVWA.

The benign regression suite checks that the expected HTML escaping is applied without deleting or altering Markdown, entity, dependency-string, and safe-path inputs. `src/engine/patch_generator.js` remains an initial text-based remediation prototype; the closed-loop test applies its DOM-sink mutation and verifies the result in Playwright.

## Comparative verification benchmarks

Run `npm run benchmark` to compare scanner-only, fix-only, and ProofLock closed-loop workflows against the local benchmark applications in `tests/benchmark_apps/`. Each run writes a detailed report under `artifacts/benchmarks/` and appends its SHA-256 digest to `artifacts/benchmark-ledger.jsonl`. Run `npm run verify:benchmark` to verify every report digest and the cross-run hash chain. CI restores and saves the ledger plus its referenced reports between workflow runs.

The report defines Verified-Fix Rate (verified vulnerable-app fixes / vulnerable applications), False-Fix Rate (failed or unverified attempted fixes / attempted fixes), and Functional Regression Rate (failed benign-input checks / all benign-input checks after workflow changes). Rates are fractions from 0 to 1. Scanner-only fix-related rates are reported as `null` because that workflow makes no fixes. It also reports scanner detection/false positives, per-application elapsed time, per-workflow elapsed time, and total wall-clock pipeline time.

For authenticated ledger records, provide `PROOFLOCK_EVIDENCE_HMAC_KEY` when running both benchmark and verification commands. Without the key, SHA-256 chaining detects report edits and broken links but does not authenticate who created the evidence.

## Supply-chain ingestion and installation pipeline

Run `npm run supply-chain` to audit the project manifest and npm/pnpm lockfile, inspect npm registry age/maintainer/release activity, run a clean install in the Docker sandbox, and aggregate the policy decision. The pipeline emits `stage1_telemetry.json` through `stage4_telemetry.json` and `final_report.json` under `artifacts/`. CI builds the restricted image from `Dockerfile.sandbox` before running the pipeline.

The sandbox copies only `package.json` and the selected lockfile into a disposable workspace. Package retrieval runs with lifecycle scripts disabled; lifecycle scripts then run in a separate container with networking disabled. Containers use a read-only root filesystem, a writable per-run workspace, dropped capabilities, no-new-privileges, and CPU, memory, process, and time limits. Set `PROOFLOCK_SANDBOX_IMAGE` to use a prebuilt image. Set `PROOFLOCK_BLOCK_ON_HIGH_RISK=false` to allow high-risk findings without blocking; incomplete registry checks and failed sandbox runs still block.

Install-script telemetry instruments Node.js child-process, filesystem, and network APIs and samples container processes with `docker top`. These are not syscall-complete traces: native syscalls and non-Node file access are not individually attributed, and short-lived processes can be missed. Docker network isolation still blocks outbound access during lifecycle execution. A working Docker daemon is required to run the real sandbox.

## AST reachability and browser correlation

`src/ast-engine/Parser.js` parses JavaScript, JSX, and TypeScript and traces supported untrusted sources (`location.search/hash`, `document.URL/referrer`, and `req`/`request` query, body, and params) to `innerHTML`, `outerHTML`, `eval`, and `document.write` sinks. It propagates taint through local variables, function parameters/returns, and a static call graph. Each flow includes source/sink locations, a data-flow trace, and the call path from a detected module call, export, or registered callback.

Static results are classified as **Potentially Reachable** when connected to a modeled entrypoint, or **Unreachable** when no such path is found. Static analysis alone does not claim runtime confirmation. `correlateRuntimeEvidence` promotes a matching finding to **Confirmed Reachable** only when Playwright observes the tainted value reaching that sink. `tests/closed_loop.spec.js` exercises this handoff against the local testbed; run `npm test` for the analyzer and browser-correlation tests. Reachability is bounded by the call-graph and source/sink patterns listed above, so unsupported dynamic dispatch or framework entrypoints may need additional modeling.
