import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { mkdir, realpath, rm } from "node:fs/promises";
import { userInfo } from "node:os";
import { join, resolve } from "node:path";
import { chromium } from "playwright";

export function requireDisposableRunner() {
  const hosted = process.env.GITHUB_ACTIONS === "true" && process.env.RUNNER_ENVIRONMENT === "github-hosted";
  assert.ok(hosted || userInfo().username === "WDAGUtilityAccount",
    "Run the real launcher only on a GitHub-hosted Windows runner or in Windows Sandbox");
}

// Register the browser/TLS wait before launch. An async launch also turns a
// synchronous spawn error into a rejection observed alongside that wait.
export async function launchDesktop(executable, origin, ready) {
  async function run() {
    requireDisposableRunner();
    const launcher = spawn(resolve(executable), ["--origin", origin], {
      stdio: "ignore", windowsHide: true, signal: AbortSignal.timeout(10_000),
    });
    const [code] = await once(launcher, "exit");
    assert.equal(code, 0, "The desktop launcher must exit successfully");
  }

  const [result] = await Promise.all([ready, run()]);
  return result;
}

async function windowId(page) {
  const session = await page.context().newCDPSession(page);
  try {
    return (await session.send("Browser.getWindowForTarget")).windowId;
  } finally {
    await session.detach();
  }
}

// The app hashes the canonical origin to select its Edge profile. Reserve a new
// profile before starting instrumentation, then let the actual exe open each window.
export async function prepareLauncher(t, executable, origin, instrument) {
  requireDisposableRunner();
  const base = process.env.LOCALAPPDATA;
  assert.ok(base, "The disposable user's application data folder is unavailable");
  const name = createHash("sha256").update(origin + "/").digest("hex").toUpperCase();
  const parent = resolve(base, "openPass", "Desktop", "Profiles");
  await mkdir(parent, { recursive: true });
  assert.equal((await realpath(parent)).toLowerCase(), parent.toLowerCase(), "Unexpected profile root");
  const profile = join(parent, name);
  await mkdir(profile); // Refuse to reuse or clean up any existing profile.
  t.after(async () => {
    assert.equal((await realpath(profile)).toLowerCase(), profile.toLowerCase(), "Unexpected profile path");
    await rm(profile, { recursive: true, maxRetries: 5, retryDelay: 200 });
  });
  const context = await instrument(profile);
  const [initial] = context.pages();
  assert.ok(initial, "Expected a control window for the new profile");
  return async () => {
    await context.clearCookies();
    const page = await launchDesktop(executable, origin, context.waitForEvent("page"));
    await page.waitForURL(origin + "/");
    assert.notEqual(await windowId(page), await windowId(initial), "The executable must open a distinct Edge window");
    t.diagnostic("Published executable opened a separate Edge app window at the pinned loopback origin");
    return page;
  };
}

export function edgeProfiles(origin, issuerOrigin, fixturePin) {
  const contexts = [];
  const unexpected = new Set();
  const fixtureOrigins = new Set([origin, issuerOrigin]);
  async function open(profile, throughLauncher) {
    const context = await chromium.launchPersistentContext(profile, {
      channel: "msedge", headless: !throughLauncher, timeout: 12_000,
      args: ["--no-first-run", "--ignore-certificate-errors-spki-list=" + fixturePin,
        ...(throughLauncher ? [] : ["--app=" + origin + "/"])],
    });
    contexts.push(context);
    context.setDefaultTimeout(8000);
    // Keep the approved loopback redirects on Edge's native network path.
    await context.route(url => !fixtureOrigins.has(url.origin), route => {
      unexpected.add(new URL(route.request().url()).origin);
      return route.abort();
    });
    return context;
  }
  return {
    open,
    assertOrigins() {
      assert.deepEqual([...unexpected], [], "Vault app requests must stay on the standalone vault and identity provider");
    },
    async close() {
      await Promise.all(contexts.map(context => context.close()));
    },
  };
}

// The published app uses a single profile per origin. Keep recovery in a
// separate Edge app profile so signing in there cannot replace the approver.
export function windowsApproval(t, temp, { origin, issuer, fixturePin }, mode) {
  const profiles = edgeProfiles(origin, issuer.issuer, fixturePin);
  const throughLauncher = mode === "launcher";
  return {
    async launch(role) {
      // Only recovery needs a second profile. Both primary-window
      // exercises must prove the published executable opened the app.
      assert.ok(["approver", "picker", "recovery"].includes(role), "Unknown Windows desktop role");
      if (throughLauncher && role !== "recovery") {
        const executable = process.env.OPENPASS_TEST_DESKTOP_LAUNCHER;
        assert.ok(executable, "Expected the published Windows app");
        const launch = await prepareLauncher(t, executable, origin, profile => profiles.open(profile, true));
        return launch();
      }
      const context = await profiles.open(join(temp, role), false);
      const [page] = context.pages();
      await page.waitForURL(origin + "/");
      return page;
    },
    async close() {
      await profiles.close();
      profiles.assertOrigins();
    },
  };
}
