# ProofLock Phase 4 Evaluation Report

## Benchmark run

- Run ID: `2026-11-28T04-56-15-626Z-eccd80e4`
- Completed: 2026-11-28
- Applications: 3 local fixtures (2 vulnerable, 1 safe)
- Total wall-clock pipeline time: 4,055 ms
- Machine-readable results: [benchmark report](./benchmarks/benchmark-2026-11-28T04-56-15-626Z-eccd80e4.json)

The benchmark compared scanner-only, fix-only, and ProofLock closed-loop workflows. Each fixture's baseline behavior was checked in a loopback-only Playwright testbed before workflow measurements. Fix workflows were checked against an XSS test vector and benign text.

## Results

| Workflow | Scanner detection | False positives | VFR | FFR | FRR | Elapsed time |
|---|---:|---:|---:|---:|---:|---:|
| Scanner-only | 2/2 (100%) | 0/1 | N/A | N/A | N/A | 42.5 ms |
| Fix-only | N/A | N/A | 2/2 (100%) | 0/2 (0%) | 0/3 (0%) | 954.5 ms |
| ProofLock closed-loop | 2/2 (100%) | 0/1 | 2/2 (100%) | 0/2 (0%) | 0/3 (0%) | 1,084.7 ms |

VFR is verified vulnerable-app fixes divided by vulnerable applications. FFR is failed or unverified attempted fixes divided by attempted fixes. FRR is failed benign-input checks divided by all benign-input checks. Scanner-only does not attempt fixes, so its fix-related metrics are not applicable. Per-application results and timings are in the JSON report.

## Evidence integrity

`npm run verify:benchmark` passed after this run and verified all 5 linked benchmark reports. The latest ledger record hash is `ffa1d5a875dc6f35594ec7789b81c18575d1f533eced5049faa5278f398642fc`. The new report SHA-256 is `21402f7d4b8654167da79ca068af86218b6c9407e9ebf95e7fc40c2d228e92ea`. The [benchmark ledger](./benchmark-ledger.jsonl) chains report digests and run records.

No HMAC key was configured for this run. The SHA-256 chain detects report edits and broken links, but does not authenticate who created the evidence.

## Limitations

This is a small, deterministic fixture benchmark, not a representative survey of production applications. The rates are based on two vulnerable and one safe application, with three benign checks per fix workflow; they should not be generalized as expected real-world performance. Timings are from one local run and are not statistical averages. The fix-only workflow uses fixture ground truth to select cases to patch, while the closed-loop workflow also depends on scanner output.

This report documents the evaluation; no external paper submission or venue-specific manuscript package was created.
