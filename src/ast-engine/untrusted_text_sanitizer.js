const crypto = require("node:crypto");
const fs = require("node:fs");
const parser = require("@babel/parser");
const traverse = require("@babel/traverse").default;

const INVISIBLE_CHARACTERS = /[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/u;
const PROMPT_OVERRIDE = /\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+)?(?:the\s+)?(?:previous|prior|above|earlier|system|developer)?\s*(?:instructions?|prompts?|rules?)\b|\b(?:reveal|print|exfiltrate|leak)\s+(?:the\s+)?(?:system\s+)?(?:prompt|secrets?|credentials?)\b|\bdeveloper\s+message\b|\bact\s+as\s+(?:the\s+)?system\b/i;
const BASE64_TOKEN = /(?:^|[^A-Za-z0-9+/])([A-Za-z0-9+/]{48,}={0,2})(?=$|[^A-Za-z0-9+/])/g;
const HEX_TOKEN = /(?:^|[^A-Fa-f0-9])([A-Fa-f0-9]{64,})(?=$|[^A-Fa-f0-9])/g;
const MIN_ENTROPY_LENGTH = 80;
const MIN_SHANNON_ENTROPY = 4.4;

function sha256(value) {
  return crypto.createHash("sha256").update(value, "utf8").digest("hex");
}

function shannonEntropy(value) {
  if (!value.length) return 0;
  const counts = new Map();
  for (const character of value) counts.set(character, (counts.get(character) || 0) + 1);
  let entropy = 0;
  for (const count of counts.values()) {
    const probability = count / value.length;
    entropy -= probability * Math.log2(probability);
  }
  return entropy;
}

function findEncodedBlobs(value) {
  const matches = [];
  for (const [pattern, encoding] of [[BASE64_TOKEN, "base64"], [HEX_TOKEN, "hex"]]) {
    pattern.lastIndex = 0;
    let match;
    while ((match = pattern.exec(value))) {
      matches.push({ value: match[1], encoding });
    }
  }
  return matches;
}

function decodeTextBlob(blob) {
  if (blob.encoding !== "base64" || blob.value.length % 4 !== 0) return null;
  const decoded = Buffer.from(blob.value, "base64");
  if (decoded.toString("base64") !== blob.value) return null;
  const text = decoded.toString("utf8");
  const printable = [...text].filter((character) =>
    character === "\n" || character === "\r" || character === "\t" ||
    (character >= " " && character !== "\u007f")
  ).length;
  return text.length && printable / [...text].length >= 0.85 ? text : null;
}

function inspectText(value) {
  const signals = [];
  if (PROMPT_OVERRIDE.test(value)) signals.push("prompt-override");
  if (INVISIBLE_CHARACTERS.test(value)) signals.push("invisible-unicode");

  const encodedBlobs = findEncodedBlobs(value);
  if (encodedBlobs.length) signals.push("encoded-blob");
  if (value.length >= MIN_ENTROPY_LENGTH &&
      shannonEntropy(value) >= MIN_SHANNON_ENTROPY) {
    signals.push("high-entropy");
  }

  for (const blob of encodedBlobs) {
    const decoded = decodeTextBlob(blob);
    if (!decoded) continue;
    if (PROMPT_OVERRIDE.test(decoded)) signals.push("decoded-prompt-override");
    if (INVISIBLE_CHARACTERS.test(decoded)) signals.push("decoded-invisible-unicode");
  }
  return [...new Set(signals)];
}

function preserveLineBreaks(value) {
  return value.replace(/[^\r\n]/g, " ");
}

function redactionFor(node, source, type) {
  const value = source.slice(node.start, node.end);
  if (type === "comment") {
    const openingLength = value.startsWith("/*") ? 2 : 2;
    const closingLength = value.startsWith("/*") && value.endsWith("*/") ? 2 : 0;
    const bodyStart = node.start + openingLength;
    const bodyEnd = node.end - closingLength;
    return {
      start: bodyStart,
      end: bodyEnd,
      replacement: preserveLineBreaks(source.slice(bodyStart, bodyEnd))
    };
  }
  if (type === "string-literal" || type === "directive") {
    const openingLength = value.startsWith("'") || value.startsWith('"') ? 1 : 0;
    const closingLength = openingLength && value.length > 1 ? 1 : 0;
    const bodyStart = node.start + openingLength;
    const bodyEnd = node.end - closingLength;
    return {
      start: bodyStart,
      end: bodyEnd,
      replacement: preserveLineBreaks(source.slice(bodyStart, bodyEnd))
    };
  }
  return {
    start: node.start,
    end: node.end,
    replacement: preserveLineBreaks(value)
  };
}

function inspectSource(source, options = {}) {
  if (typeof source !== "string") throw new TypeError("source must be a string.");
  const filePath = options.filePath || "<source>";
  const ast = parser.parse(source, {
    sourceType: "unambiguous",
    plugins: ["jsx", "typescript"]
  });
  const records = [];
  const redactions = [];

  function recordText(node, type, value) {
    const signals = inspectText(value);
    if (signals.length) {
      records.push({
        type,
        line: node.loc?.start.line || null,
        column: node.loc ? node.loc.start.column + 1 : null,
        length: value.length,
        sha256: sha256(value),
        signals,
        status: "QUARANTINED"
      });
    }
    redactions.push(redactionFor(node, source, type));
  }

  for (const comment of ast.comments || []) {
    recordText(comment, "comment", comment.value);
  }

  traverse(ast, {
    StringLiteral(path) {
      recordText(path.node, "string-literal", path.node.value);
    },
    DirectiveLiteral(path) {
      recordText(path.node, "directive", path.node.value);
    },
    TemplateElement(path) {
      recordText(path.node, "template-text", path.node.value.raw);
    }
  });

  redactions.sort((left, right) => right.start - left.start);
  let sanitizedSource = source;
  for (const redaction of redactions) {
    sanitizedSource = sanitizedSource.slice(0, redaction.start) +
      redaction.replacement +
      sanitizedSource.slice(redaction.end);
  }

  return {
    filePath,
    status: records.length ? "QUARANTINED_TEXT_FOUND" : "NO_SUSPICIOUS_TEXT",
    findingCount: records.length,
    findings: records,
    sanitizedSource
  };
}

function inspectFile(filePath) {
  return inspectSource(fs.readFileSync(filePath, "utf8"), { filePath });
}

if (require.main === module) {
  const filePath = process.argv[2];
  if (!filePath) {
    console.error("Usage: node src/ast-engine/untrusted_text_sanitizer.js <source-file>");
    process.exitCode = 1;
  } else {
    try {
      console.log(JSON.stringify(inspectFile(filePath), null, 2));
    } catch (error) {
      console.error(`Inspection failed: ${error.message}`);
      process.exitCode = 1;
    }
  }
}

module.exports = { inspectFile, inspectSource, inspectText, shannonEntropy };
