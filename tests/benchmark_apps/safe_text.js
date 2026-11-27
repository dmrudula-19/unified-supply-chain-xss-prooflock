const message = new URLSearchParams(location.search).get("message") || "";
const output = document.getElementById("output");
output.textContent = message;
