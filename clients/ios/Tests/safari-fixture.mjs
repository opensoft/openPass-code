import { readFileSync } from "node:fs";
import { createServer } from "node:https";

const [keyPath, certificatePath] = process.argv.slice(2);
const host = "127.0.0.1";
const port = 8443;
const form = `<!doctype html><html lang="en"><meta name="viewport" content="width=device-width">
  <title>openPass Safari QA</title><h1>openPass Safari QA</h1>
  <form method="post" action="/login">
    <label for="username">QA username</label>
    <input id="username" name="username" type="text" autocomplete="username" autocapitalize="none">
    <label for="password">QA password</label>
    <input id="password" name="password" type="password" autocomplete="current-password">
    <button type="submit">Verify synthetic login</button>
    <button type="button" id="check-empty">Check empty login</button>
    <output id="check-result"></output>
  </form>
  <script>
    document.querySelector("#check-empty").addEventListener("click", () => {
      const blank = ["#username", "#password"].every(selector => document.querySelector(selector).value === "");
      document.querySelector("#check-result").textContent = blank
        ? "Both synthetic login fields are empty"
        : "Unexpected data in the synthetic login fields";
    });
  </script></html>`;

createServer({ key: readFileSync(keyPath), cert: readFileSync(certificatePath) }, async (request, response) => {
  response.setHeader("Content-Type", "text/html; charset=utf-8");
  response.setHeader("Cache-Control", "no-store");
  if (request.url !== "/login") {
    response.writeHead(404).end();
    return;
  }
  if (request.method === "GET") {
    response.end(form);
    return;
  }
  if (request.method !== "POST") {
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
}).listen(port, host);
