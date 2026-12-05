const { parse } = require("@babel/parser");

function parseAssignment(unsafeSnippet) {
  if (typeof unsafeSnippet !== "string" || !unsafeSnippet.trim()) {
    throw new TypeError("A non-empty JavaScript assignment is required.");
  }

  let program;
  try {
    program = parse(unsafeSnippet, { sourceType: "unambiguous" });
  } catch (error) {
    throw new Error(`Cannot generate a remediation patch for invalid JavaScript: ${error.message}`);
  }

  const statements = program.program.body;
  const statement = statements.length === 1 ? statements[0] : null;
  const expression = statement && statement.type === "ExpressionStatement"
    ? statement.expression
    : null;
  if (!expression || expression.type !== "AssignmentExpression" || expression.operator !== "=") {
    throw new Error("Remediation patches require one direct JavaScript assignment.");
  }

  return { expression, source: unsafeSnippet };
}

function replaceNode(source, node, replacement) {
  return source.slice(0, node.start) + replacement + source.slice(node.end);
}

function parseCall(unsafeSnippet) {
  if (typeof unsafeSnippet !== "string" || !unsafeSnippet.trim()) {
    throw new TypeError("A non-empty JavaScript call is required.");
  }
  let program;
  try {
    program = parse(unsafeSnippet, { sourceType: "unambiguous" });
  } catch (error) {
    throw new Error(`Cannot generate a remediation patch for invalid JavaScript: ${error.message}`);
  }
  const statements = program.program.body;
  const statement = statements.length === 1 ? statements[0] : null;
  const expression = statement && statement.type === "ExpressionStatement"
    ? statement.expression
    : null;
  if (!expression || expression.type !== "CallExpression") {
    throw new Error("DOM insertion patches require one direct method call.");
  }
  return { expression, source: unsafeSnippet };
}

function generateRemediationPatch(vulnerabilityType, unsafeSnippet) {
  if (vulnerabilityType === "DOM_INSERTION_SINK") {
    const { expression, source } = parseCall(unsafeSnippet);
    const callee = expression.callee;
    if (
      callee.type !== "MemberExpression" ||
      callee.computed ||
      callee.property.type !== "Identifier" ||
      callee.property.name !== "insertAdjacentHTML" ||
      expression.arguments.length < 2
    ) {
      throw new Error("DOM_INSERTION_SINK patches require a direct insertAdjacentHTML call.");
    }
    return {
      vulnerability: vulnerabilityType,
      original: unsafeSnippet,
      patch: replaceNode(source, callee.property, "insertAdjacentText"),
      recommendation: "Replaced insertAdjacentHTML with insertAdjacentText to preserve position while rendering the value as text.",
      timestamp: new Date().toISOString()
    };
  }

  const { expression, source } = parseAssignment(unsafeSnippet);
  const left = expression.left;
  if (left.type !== "MemberExpression" || left.computed || left.property.type !== "Identifier") {
    throw new Error("The assignment must target a supported DOM property.");
  }

  let patchedCode;
  let explanation;
  if (
    vulnerabilityType === "DOM_REFLECTED_SINK" ||
    vulnerabilityType === "SCRIPT_INJECT_VECTOR"
  ) {
    if (left.property.name !== "innerHTML") {
      throw new Error(`${vulnerabilityType} patches require a direct innerHTML assignment.`);
    }
    patchedCode = replaceNode(source, left.property, "textContent");
    explanation = "Replaced the innerHTML assignment with textContent so the value is rendered as text, not markup.";
  } else if (vulnerabilityType === "UNSANITIZED_ATTRIBUTE") {
    if (!/^on[a-z]+$/i.test(left.property.name)) {
      throw new Error("UNSANITIZED_ATTRIBUTE patches require a direct inline event-handler assignment.");
    }
    patchedCode = replaceNode(source, expression.right, "null");
    explanation = `Disabled the inline ${left.property.name} handler by assigning null.`;
  } else {
    throw new Error(`Unsupported vulnerability type: ${vulnerabilityType}`);
  }

  return {
    vulnerability: vulnerabilityType,
    original: unsafeSnippet,
    patch: patchedCode,
    recommendation: explanation,
    timestamp: new Date().toISOString()
  };
}

module.exports = { generateRemediationPatch };
