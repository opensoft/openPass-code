import assert from "node:assert/strict";
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { chromium, firefox } from "playwright";

const moduleSource = await readFile(new URL("../../src/human-vault/web/incident-notifications.mjs",
  import.meta.url));

for (const browserType of [chromium, firefox]) {
  test(`${browserType.name()} keeps a notification target within one profile only`,
    { timeout: 60_000 }, async () => {
      const server = createServer((request, response) => {
        if (request.url === "/incident-notifications.mjs") {
          response.writeHead(200, { "content-type": "text/javascript" });
          response.end(moduleSource);
        } else {
          response.writeHead(200, { "content-type": "text/html" });
          response.end("<!doctype html><title>Disposable openPass notice target</title>");
        }
      });
      await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
      const address = server.address();
      assert.ok(address && typeof address !== "string");
      const origin = `http://127.0.0.1:${address.port}/`;
      let browser;
      try {
        browser = await (browserType === chromium ?
          chromium.launch({ channel: "chromium" }) : firefox.launch());
        const context = await browser.newContext();
        const tabs = await Promise.all([context.newPage(), context.newPage()]);
        await Promise.all(tabs.map(tab => tab.goto(origin)));
        const target = () => import("/incident-notifications.mjs")
          .then(module => module.browserIncidentTargetId());
        const [first, second] = await Promise.all(tabs.map(tab => tab.evaluate(target)));
        assert.match(first, /^[0-9a-f-]{36}$/i);
        assert.equal(second, first, "concurrent tabs must share the transactionally created ID");
        await tabs[0].reload();
        assert.equal(await tabs[0].evaluate(target), first);
        const otherContext = await browser.newContext();
        const otherTab = await otherContext.newPage();
        await otherTab.goto(origin);
        assert.notEqual(await otherTab.evaluate(target), first,
          "a separate browser profile must not inherit the target");
      } finally {
        await browser?.close();
        await new Promise(resolve => server.close(resolve));
      }
    });
}
