import { readFileSync } from "node:fs";
import { createServer } from "node:https";

const [keyPath, certificatePath, fixtureExpiry] = process.argv.slice(2);
const host = "127.0.0.1";
const approvedPort = 8443;
const differentPort = 8444;
const tls = { key: readFileSync(keyPath), cert: readFileSync(certificatePath) };

function form(port) {
  const approved = port === approvedPort;
  const title = approved ? "openPass Safari QA" : "Different-port login fixture";
  const link = approved
    ? '<a href="https://127.0.0.1:8444/login">Open different port</a>'
    : '<a href="https://127.0.0.1:8443/login">Return to approved port</a>';
  return `<!doctype html><html lang="en"><meta name="viewport" content="width=device-width">
    <title>${title}</title><h1>${title}</h1>
    <form method="post" action="/login">
      <label for="username">QA username</label>
      <input id="username" name="username" type="text" autocomplete="username" autocapitalize="none">
      <label for="password">QA password</label>
      <input id="password" name="password" type="password" autocomplete="current-password">
      <button type="submit">Verify synthetic login</button>
      <button type="button" id="check-empty">Check empty login</button>
      <output id="check-result"></output>
    </form>
    ${link}
    <output id="expiry-result" aria-live="polite"></output>
    <script>
      const expiry = ${JSON.stringify(fixtureExpiry ? Number(fixtureExpiry) : null)};
      if (expiry !== null) {
        setTimeout(() => {
          document.querySelector("#expiry-result").textContent = "Synthetic copy has reached its expiry";
        }, Math.max(0, expiry - Date.now() + 1000));
      }
      // A check made before reopening the picker cannot prove the next request left the form blank.
      const result = document.querySelector("#check-result");
      document.querySelector("#password").addEventListener("focus", () => {
        result.textContent = "";
      });
      document.querySelector("#check-empty").addEventListener("click", () => {
        const blank = ["#username", "#password"].every(selector => document.querySelector(selector).value === "");
        result.textContent = blank
          ? "Both synthetic login fields are empty"
          : "Unexpected data in the synthetic login fields";
      });
    </script></html>`;
}

async function respond(request, response) {
  response.setHeader("Content-Type", "text/html; charset=utf-8");
  response.setHeader("Cache-Control", "no-store");
  if (request.url !== "/login") {
    response.writeHead(404).end();
    return;
  }
  if (request.method === "GET") {
    response.end(form(request.socket.localPort));
    return;
  }
  if (request.method !== "POST" || request.socket.localPort !== approvedPort) {
    response.writeHead(405).end();
    return;
  }
  let body = "";
  for await (const chunk of request) {
    body += chunk;
    if (body.length > 2048) {
      response.writeHead(413).end();
      return;
    }
  }
  const login = new URLSearchParams(body);
  const passed = login.get("username") === "demo@example.test" &&
    login.get("password") === "synthetic-login-password";
  const text = passed ? "Synthetic Safari login verified" : "Synthetic Safari login did not match";
  response.writeHead(passed ? 200 : 401).end("<!doctype html><h1>" + text + "</h1>");
}

for (const port of [approvedPort, differentPort]) {
  createServer(tls, respond).listen(port, host);
}
