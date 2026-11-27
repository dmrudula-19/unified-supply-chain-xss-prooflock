const http = require("node:http");

const MAX_BODY_BYTES = 16 * 1024;
const DOM_SCRIPT = `const message = new URLSearchParams(location.search).get("message") || "";
const output = document.getElementById("output");
output.innerHTML = message;`;

function send(response, status, contentType, body) {
  response.writeHead(status, {
    "Cache-Control": "no-store",
    "Content-Type": contentType
  });
  response.end(body);
}

function readJsonBody(request) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    request.on("data", (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(new Error("Request body exceeds the testbed limit."));
        request.destroy();
        return;
      }
      chunks.push(chunk);
    });
    request.on("end", () => {
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      } catch {
        reject(new Error("Request body must be valid JSON."));
      }
    });
    request.on("error", reject);
  });
}

function pageWithOutput(content = "", script = "") {
  return `<!doctype html>
    <html lang="en">
      <head><meta charset="utf-8"><title>ProofLock local XSS testbed</title></head>
      <body><main id="output">${content}</main>${script}</body>
    </html>`;
}

function createXssTestbed() {
  let storedMessage = "";
  const server = http.createServer(async (request, response) => {
    const url = new URL(request.url, "http://127.0.0.1");

    if (request.method === "GET" && url.pathname === "/") {
      return send(response, 200, "text/html; charset=utf-8", pageWithOutput());
    }

    if (request.method === "GET" && url.pathname === "/reflected") {
      const message = url.searchParams.get("message") || "";
      return send(response, 200, "text/html; charset=utf-8", pageWithOutput(message));
    }

    if (request.method === "POST" && url.pathname === "/stored") {
      try {
        const body = await readJsonBody(request);
        if (typeof body.message !== "string") {
          return send(response, 400, "application/json; charset=utf-8", '{"error":"message must be a string"}');
        }
        storedMessage = body.message;
        return send(response, 201, "application/json; charset=utf-8", '{"stored":true}');
      } catch (error) {
        const status = error.message.includes("limit") ? 413 : 400;
        return send(response, status, "application/json; charset=utf-8", JSON.stringify({ error: error.message }));
      }
    }

    if (request.method === "GET" && url.pathname === "/stored") {
      return send(response, 200, "text/html; charset=utf-8", pageWithOutput(storedMessage));
    }

    if (request.method === "GET" && url.pathname === "/dom") {
      return send(
        response,
        200,
        "text/html; charset=utf-8",
        pageWithOutput("", '<script src="/dom.js"></script>')
      );
    }

    if (request.method === "GET" && url.pathname === "/dom.js") {
      return send(response, 200, "application/javascript; charset=utf-8", DOM_SCRIPT);
    }

    return send(response, 404, "text/plain; charset=utf-8", "Not found");
  });

  return {
    server,
    async start() {
      await new Promise((resolve, reject) => {
        server.once("error", reject);
        server.listen(0, "127.0.0.1", resolve);
      });
      return `http://127.0.0.1:${server.address().port}`;
    },
    async close() {
      const closed = new Promise((resolve, reject) => {
        server.close((error) => error ? reject(error) : resolve());
      });
      if (typeof server.closeAllConnections === "function") server.closeAllConnections();
      await closed;
    }
  };
}

module.exports = { createXssTestbed };
