const path = require("path");
const { verifyLedger } = require("./evidence_integrity.js");
const ROOT = path.resolve(__dirname, "../..");

const ledgerPath = process.argv[2]
  ? path.resolve(process.cwd(), process.argv[2])
  : path.join(ROOT, "artifacts", "benchmark-ledger.jsonl");
const result = verifyLedger(ledgerPath);
console.log(JSON.stringify(result, null, 2));
if (!result.valid) process.exitCode = 1;
