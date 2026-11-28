const { test, expect } = require("@playwright/test");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { hashRecord, verifyLedger } = require("../src/benchmark/evidence_integrity.js");

const ROOT = path.resolve(__dirname, "..");

test("detects evidence tampering and broken links across benchmark runs", () => {
  const testDirectory = path.join(ROOT, "artifacts", `.integrity-test-${Date.now()}`);
  const ledgerPath = path.join(testDirectory, "ledger.jsonl");
  const firstReport = path.join(testDirectory, "first.json");
  const secondReport = path.join(testDirectory, "second.json");
  fs.mkdirSync(testDirectory, { recursive: true });

  try {
    const firstBytes = JSON.stringify({ run: 1 });
    const secondBytes = JSON.stringify({ run: 2 });
    fs.writeFileSync(firstReport, firstBytes);
    fs.writeFileSync(secondReport, secondBytes);
    const firstFields = {
      runId: "run-1",
      reportPath: path.relative(ROOT, firstReport).split(path.sep).join("/"),
      reportSha256: crypto.createHash("sha256").update(firstBytes).digest("hex"),
      previousRecordSha256: null
    };
    const firstEntry = { ...firstFields, recordSha256: hashRecord(firstFields) };
    const secondFields = {
      runId: "run-2",
      reportPath: path.relative(ROOT, secondReport).split(path.sep).join("/"),
      reportSha256: crypto.createHash("sha256").update(secondBytes).digest("hex"),
      previousRecordSha256: firstEntry.recordSha256
    };
    const secondEntry = { ...secondFields, recordSha256: hashRecord(secondFields) };
    const ledgerContents = `${JSON.stringify(firstEntry)}\n${JSON.stringify(secondEntry)}\n`;
    fs.writeFileSync(ledgerPath, ledgerContents);

    expect(verifyLedger(ledgerPath).valid).toBe(true);
    const brokenLink = {
      ...secondEntry,
      previousRecordSha256: "invalid"
    };
    fs.writeFileSync(ledgerPath, `${JSON.stringify(firstEntry)}\n${JSON.stringify(brokenLink)}\n`);
    expect(verifyLedger(ledgerPath).errors.some((error) => error.includes("previous-record link"))).toBe(true);

    fs.writeFileSync(ledgerPath, ledgerContents);
    fs.appendFileSync(firstReport, "tampered");
    const verification = verifyLedger(ledgerPath);
    expect(verification.valid).toBe(false);
    expect(verification.errors.some((error) => error.includes("report digest"))).toBe(true);

    fs.writeFileSync(ledgerPath, "");
    const previousKey = process.env.PROOFLOCK_EVIDENCE_HMAC_KEY;
    process.env.PROOFLOCK_EVIDENCE_HMAC_KEY = "test-only-evidence-key";
    try {
      const unsignedFields = {
        runId: "unsigned-run",
        reportPath: path.relative(ROOT, secondReport).split(path.sep).join("/"),
        reportSha256: crypto.createHash("sha256").update(secondBytes).digest("hex"),
        previousRecordSha256: null
      };
      fs.writeFileSync(ledgerPath, `${JSON.stringify({
        ...unsignedFields,
        recordSha256: hashRecord(unsignedFields)
      })}\n`);
      expect(verifyLedger(ledgerPath).errors.some((error) => error.includes("missing HMAC"))).toBe(true);

      const authenticatedFields = {
        runId: "authenticated-run",
        reportPath: path.relative(ROOT, secondReport).split(path.sep).join("/"),
        reportSha256: crypto.createHash("sha256").update(secondBytes).digest("hex"),
        previousRecordSha256: null
      };
      const authenticatedEntry = {
        ...authenticatedFields,
        recordSha256: hashRecord(authenticatedFields),
        hmacSha256: crypto.createHmac("sha256", process.env.PROOFLOCK_EVIDENCE_HMAC_KEY)
          .update(JSON.stringify(authenticatedFields))
          .digest("hex")
      };
      fs.writeFileSync(ledgerPath, `${JSON.stringify(authenticatedEntry)}\n`);
      expect(verifyLedger(ledgerPath).valid).toBe(true);
      process.env.PROOFLOCK_EVIDENCE_HMAC_KEY = "incorrect-test-key";
      expect(verifyLedger(ledgerPath).errors.some((error) => error.includes("HMAC"))).toBe(true);
    } finally {
      if (previousKey === undefined) delete process.env.PROOFLOCK_EVIDENCE_HMAC_KEY;
      else process.env.PROOFLOCK_EVIDENCE_HMAC_KEY = previousKey;
    }
  } finally {
    fs.rmSync(testDirectory, { recursive: true, force: true });
  }
});
