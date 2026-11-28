const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const ROOT = path.resolve(__dirname, "../..");

function hashRecord(fields) {
  return crypto.createHash("sha256").update(JSON.stringify(fields)).digest("hex");
}

function fieldsFor(entry) {
  return {
    runId: entry.runId,
    reportPath: entry.reportPath,
    reportSha256: entry.reportSha256,
    previousRecordSha256: entry.previousRecordSha256
  };
}

function isWithinRoot(filePath) {
  const relative = path.relative(ROOT, filePath);
  return relative !== "" && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative);
}

function verifyLedger(ledgerPath = path.join(ROOT, "artifacts", "benchmark-ledger.jsonl")) {
  if (!fs.existsSync(ledgerPath)) {
    return { valid: false, verifiedRuns: 0, errors: ["Benchmark ledger does not exist."] };
  }

  const errors = [];
  const lines = fs.readFileSync(ledgerPath, "utf8").split(/\r?\n/).filter(Boolean);
  let previousRecordSha256 = null;

  lines.forEach((line, index) => {
    let entry;
    try {
      entry = JSON.parse(line);
    } catch (error) {
      errors.push(`Ledger line ${index + 1} is not valid JSON.`);
      return;
    }

    const fields = fieldsFor(entry);
    if (entry.previousRecordSha256 !== previousRecordSha256) {
      errors.push(`Ledger line ${index + 1} has an invalid previous-record link.`);
    }
    if (entry.recordSha256 !== hashRecord(fields)) {
      errors.push(`Ledger line ${index + 1} record hash does not match.`);
    }

    const reportPath = path.resolve(ROOT, entry.reportPath || "");
    if (!isWithinRoot(reportPath) || !fs.existsSync(reportPath)) {
      errors.push(`Ledger line ${index + 1} references a missing or out-of-root report.`);
    } else {
      const reportHash = crypto.createHash("sha256")
        .update(fs.readFileSync(reportPath))
        .digest("hex");
      if (reportHash !== entry.reportSha256) {
        errors.push(`Ledger line ${index + 1} report digest does not match.`);
      }
    }

    const key = process.env.PROOFLOCK_EVIDENCE_HMAC_KEY;
    if (key && !entry.hmacSha256) {
      errors.push(`Ledger line ${index + 1} is missing HMAC authentication.`);
    }
    if (entry.hmacSha256) {
      if (!key) {
        errors.push(`Ledger line ${index + 1} requires PROOFLOCK_EVIDENCE_HMAC_KEY.`);
      } else {
        const expectedHmac = crypto.createHmac("sha256", key)
          .update(JSON.stringify(fields))
          .digest("hex");
        const actual = Buffer.from(entry.hmacSha256, "hex");
        const expected = Buffer.from(expectedHmac, "hex");
        if (actual.length !== expected.length || !crypto.timingSafeEqual(actual, expected)) {
          errors.push(`Ledger line ${index + 1} HMAC does not match.`);
        }
      }
    }

    previousRecordSha256 = entry.recordSha256;
  });

  return {
    valid: errors.length === 0 && lines.length > 0,
    verifiedRuns: lines.length,
    latestRecordSha256: previousRecordSha256,
    errors
  };
}

function appendLedgerEntry(reportPath, reportHash, runId) {
  const ledgerPath = path.join(ROOT, "artifacts", "benchmark-ledger.jsonl");
  fs.mkdirSync(path.dirname(ledgerPath), { recursive: true });

  if (fs.existsSync(ledgerPath)) {
    const existing = verifyLedger(ledgerPath);
    if (!existing.valid) {
      throw new Error(`Refusing to append to an invalid evidence ledger: ${existing.errors.join(" ")}`);
    }
  }

  const lines = fs.existsSync(ledgerPath)
    ? fs.readFileSync(ledgerPath, "utf8").split(/\r?\n/).filter(Boolean)
    : [];
  const previous = lines.length ? JSON.parse(lines[lines.length - 1]) : null;
  const fields = {
    runId,
    reportPath: path.relative(ROOT, reportPath).split(path.sep).join("/"),
    reportSha256: reportHash,
    previousRecordSha256: previous ? previous.recordSha256 : null
  };
  const entry = {
    ...fields,
    recordSha256: hashRecord(fields)
  };
  const key = process.env.PROOFLOCK_EVIDENCE_HMAC_KEY;
  if (key) {
    entry.hmacSha256 = crypto.createHmac("sha256", key)
      .update(JSON.stringify(fields))
      .digest("hex");
  }
  fs.appendFileSync(ledgerPath, `${JSON.stringify(entry)}\n`);
  return { ledgerPath, entry };
}

module.exports = { appendLedgerEntry, hashRecord, verifyLedger };
