// Vulnerable test case for AST reachability taint parser
const untrustedInput = req.body.userInput;
eval(untrustedInput); // Dangerous sink
element.innerHTML = untrustedInput; // DOM XSS sink
