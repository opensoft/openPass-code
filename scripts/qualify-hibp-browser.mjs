import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { chromium } from "playwright";

// One-shot browser CORS and parser check using a disposable HTTPS page. It
// neither opens a vault nor enables the product's monitoring or alerts.
const origin = "https://openpass-hibp-qualification.invalid";
const catalogUrl = "https://haveibeenpwned.com/api/v3/breaches";
const modules = new Set(["hibp-catalog.mjs", "item-types.mjs", "totp.mjs"]);
const browser = await chromium.launch({ headless: true,
  executablePath: process.argv[2] || process.env.OPENPASS_TEST_BROWSER_PATH || undefined });

try {
  const context = await browser.newContext({ serviceWorkers: "block" });
  const externalRequests = [];
  context.on("request", request => {
    if (!request.url().startsWith(`${origin}/`)) externalRequests.push(request);
  });
  await context.route(`${origin}/**`, async route => {
    const path = new URL(route.request().url()).pathname;
    if (path === "/") {
      await route.fulfill({ status: 200, contentType: "text/html",
        body: "<!doctype html><title>openPass source qualification</title>" });
      return;
    }
    const name = path.slice("/assets/".length);
    if (!path.startsWith("/assets/") || !modules.has(name)) {
      await route.fulfill({ status: 404, body: "" });
      return;
    }
    const source = await readFile(new URL(`../src/human-vault/web/${name}`, import.meta.url));
    await route.fulfill({ status: 200, contentType: "text/javascript", body: source });
  });

  const page = await context.newPage();
  await page.goto(`${origin}/`);
  const summary = await page.evaluate(async () => {
    const { fetchHibpCatalog } = await import("/assets/hibp-catalog.mjs");
    const catalog = await fetchHibpCatalog();
    return { fetchedAt: catalog.fetchedAt, notices: catalog.notices.length,
      held: catalog.notices.filter(notice => notice.held !== null).length };
  });
  assert.equal(externalRequests.length, 1);
  const request = externalRequests[0];
  assert.equal(request.url(), catalogUrl);
  assert.equal(request.method(), "GET");
  const headers = await request.allHeaders();
  assert.equal(headers.origin, origin);
  assert.equal(headers.authorization, undefined);
  assert.equal(headers.cookie, undefined);
  assert.equal(headers.referer, undefined);
  assert.ok(summary.notices > 0);
  console.log(JSON.stringify({ ...summary, browser: browser.version(), requests: 1 }));
} finally {
  await browser.close();
}
