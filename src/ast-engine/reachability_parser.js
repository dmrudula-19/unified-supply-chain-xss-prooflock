const path = require("node:path");
const analyzer = require("./Parser.js");

module.exports = analyzer;

if (require.main === module) {
  const filePath = process.argv[2] ||
    path.join(__dirname, "fixtures", "reachability_sample.js");
  analyzer.printAnalysis(filePath);
}
