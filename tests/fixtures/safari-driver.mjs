import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { setTimeout as delay } from "node:timers/promises";
import { promisify } from "node:util";
import { webkit } from "playwright";
import { reservePort } from "./oidc.ts";

export function requireHostedMac() {
  assert.ok(process.platform === "darwin" && process.env.GITHUB_ACTIONS === "true" &&
    process.env.OPENPASS_TEST_RUNNER === "github-hosted" && process.env.RUNNER_TEMP,
  "Installed Safari checks require a disposable GitHub-hosted macOS runner");
}

export async function waitFor(label, observe, timeout = 10_000) {
  const deadline = Date.now() + timeout;
  do {
    const value = await observe();
    if (value) return value;
    await delay(100);
  } while (Date.now() < deadline);
  assert.fail("Timed out waiting for " + label);
}

// A Playwright preflight exercises the same pages. Only SafariDriver can qualify installed Safari.
export async function webKitDriver(t) {
  const browser = await webkit.launch({ headless: true });
  t.after(() => browser.close());
  t.diagnostic("Playwright WebKit " + browser.version());
  let page;
  return {
    async open(origin) {
      await page?.context().close();
      const context = await browser.newContext({ ignoreHTTPSErrors: true });
      context.setDefaultTimeout(10_000);
      page = await context.newPage();
      await page.goto(origin);
    },
    reload: () => page.reload(),
    evaluate: (fn, arg) => page.evaluate(fn, arg),
    click: selector => page.locator(selector).first().click(),
    type: (selector, text) => page.locator(selector).first().fill(text),
  };
}

export async function safariDriver(t, foreground) {
  requireHostedMac();
  const driverPort = await reservePort();
  const driverUrl = "http://127.0.0.1:" + driverPort;
  const elementKey = "element-6066-11e4-a52e-4f735466cecf";
  const driver = spawn("/usr/bin/safaridriver", ["-p", String(driverPort)], { stdio: "ignore" });
  let session;
  t.after(async () => {
    try {
      await closeSafari();
    } finally {
      if (driver.exitCode === null && !driver.killed) driver.kill();
    }
  });

  async function command(method, path, body) {
    const response = await fetch(driverUrl + path, {
      method,
      headers: { "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(45_000),
    });
    const { value } = await response.json();
    if (!response.ok) {
      const action = session ? path.replace(session, "<session>") : path;
      throw new Error([method, action, value.error].join(" "));
    }
    return value;
  }

  function wd(method, action, body) {
    return command(method, "/session/" + session + action, body);
  }

  async function element(selector) {
    await waitFor(selector, () => evaluate(s => !!document.querySelector(s)?.getClientRects().length, selector));
    return (await wd("POST", "/element", { using: "css selector", value: selector }))[elementKey];
  }

  async function click(selector) {
    await wd("POST", "/element/" + await element(selector) + "/click", {});
  }

  async function type(selector, text) {
    const path = "/element/" + await element(selector);
    await wd("POST", path + "/clear", {});
    await wd("POST", path + "/value", { text });
  }

  async function launchSafari() {
    const result = await command("POST", "/session", { capabilities: { alwaysMatch: {
      browserName: "safari", acceptInsecureCerts: true,
    } } });
    session = result.sessionId;
    assert.equal(result.capabilities.browserName.toLowerCase(), "safari");
    t.diagnostic("Installed Safari " + result.capabilities.browserVersion);
  }

  async function closeSafari() {
    if (!session) return;
    await wd("DELETE", "");
    session = undefined;
  }
  // Test functions and their input travel separately. Keep fixture values out of the script and diagnostics.
  function evaluate(fn, arg) {
    const script = "Promise.resolve((" + fn.toString() + ")(arguments[0])).then(arguments[1], () => arguments[1](null));";
    return wd("POST", "/execute/async", { script, args: [arg ?? null] });
  }
  await waitFor("Safari WebDriver", async () => {
    if (driver.exitCode !== null) assert.fail("Safari WebDriver exited before listening");
    try {
      // The driver can accept a session only after its status endpoint is available.
      return (await command("GET", "/status")).ready;
    } catch (error) {
      if (error instanceof TypeError) return false;
      throw error;
    }
  });

  return {
    async open(origin) {
      await closeSafari();
      await launchSafari();
      await wd("POST", "/url", { url: origin });
      if (foreground) {
        await promisify(execFile)("/usr/bin/open", ["-a", "Safari"], { timeout: 4000 });
        await waitFor("Safari page focus", () => evaluate(() => document.hasFocus()));
      }
    },
    reload: () => wd("POST", "/refresh", {}),
    evaluate, click, type,
  };
}
