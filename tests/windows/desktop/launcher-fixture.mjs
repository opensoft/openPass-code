import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { mkdir, realpath, rm } from "node:fs/promises";
import { userInfo } from "node:os";
import { join, resolve } from "node:path";

export function requireDisposableRunner() {
  const hosted = process.env.GITHUB_ACTIONS === "true" && process.env.RUNNER_ENVIRONMENT === "github-hosted";
  assert.ok(hosted || userInfo().username === "WDAGUtilityAccount",
    "Run the real launcher only on a GitHub-hosted Windows runner or in Windows Sandbox");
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
    const opened = context.waitForEvent("page");
    const launcher = spawn(resolve(executable), ["--origin", origin], {
      stdio: "ignore", windowsHide: true, signal: AbortSignal.timeout(10_000),
    });
    const [page, [code]] = await Promise.all([opened, once(launcher, "exit")]);
    assert.equal(code, 0, "The desktop launcher must exit successfully");
    await page.waitForURL(origin + "/");
    assert.notEqual(await windowId(page), await windowId(initial), "The executable must open a distinct Edge window");
    t.diagnostic("Published executable opened a separate Edge app window at the pinned loopback origin");
    return page;
  };
}
