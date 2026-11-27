const analyzer = require("./reachability_analyzer.js");

module.exports = analyzer;

if (require.main === module) {
  const filePath = process.argv[2];
  if (!filePath) {
    console.error("Usage: node ast-engine/Parser.js <file>");
    process.exitCode = 1;
  } else {
    analyzer.printAnalysis(filePath);
  }
}
