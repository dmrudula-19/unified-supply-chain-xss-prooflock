const rawMessage = new URLSearchParams(location.search).get("message") || "";
const message = rawMessage;
const output = document.getElementById("output");
output.innerHTML = message;
