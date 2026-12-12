import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { execFile } from "node:child_process";
import { once } from "node:events";
import { mkdir, mkdtemp, readFile, rm, symlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { chromium } from "playwright";
import { closeHttpsServer } from "../../fixtures/oidc-issuer.ts";
import { exerciseDesktopVault } from "../../fixtures/desktop-app.mjs";
import { createDesktopVaultFixture, testVaultRecovery } from "../../fixtures/desktop-vault.mjs";

const launcher = fileURLToPath(new URL("../../../desktop/linux/openpass-desktop.mjs", import.meta.url));
const exec = promisify(execFile);

testVaultRecovery("Linux desktop launches the standalone vault with an isolated profile",
  { skip: process.platform !== "linux", timeout: 90_000 }, async (t, outage) => {
    const tempRoot = resolve(tmpdir());
    const temp = await mkdtemp(join(tempRoot, "openpass-linux-desktop-"));
    assert.equal(dirname(temp), tempRoot);

    const { origin, port, issuer, vault, fixturePin } = await createDesktopVaultFixture("linux-desktop", outage);
    const argsPath = join(temp, "browser-args");
    const env = {
      ...process.env,
      OPENPASS_FIXTURE_CHROMIUM: chromium.executablePath(),
      OPENPASS_FIXTURE_SPKI: fixturePin, OPENPASS_FIXTURE_ARGS: argsPath,
    };
    const expectedDigest = createHash("sha256").update(origin + "/").digest("hex");
    const profileFor = state => join(state, "openpass", "desktop", "profiles", expectedDigest);
    const runLauncher = state => exec(launcher, ["--origin", origin], {
      env: { ...env, XDG_STATE_HOME: state }, timeout: 8000,
    });
    try {
      for (const invalid of [
        "http://127.0.0.1:8443", "https://example.test", "https://127.1:8443",
        "https://127.0.0.1:0", "https://user@127.0.0.1:8443",
        "https://127.0.0.1:8443/admin", "https://127.0.0.1:8443?query", "https://127.0.0.1:8443/#fragment",
      ]) {
        await assert.rejects(exec(launcher, ["--origin", invalid], { env, timeout: 4000 }),
          { code: 1, stderr: /canonical HTTPS loopback/ });
      }
      const publicState = join(temp, "public-profile");
      await mkdir(profileFor(publicState), { recursive: true, mode: 0o755 });
      await assert.rejects(runLauncher(publicState), { code: 1, stderr: /private directory/ });
      const linkedState = join(temp, "linked-profile");
      await mkdir(dirname(profileFor(linkedState)), { recursive: true, mode: 0o700 });
      await symlink(profileFor(publicState), profileFor(linkedState), "dir");
      await assert.rejects(runLauncher(linkedState), { code: 1, stderr: /private directory/ });
      await assert.rejects(readFile(argsPath, "utf8"), { code: "ENOENT" });
      t.diagnostic("Unsafe launch addresses and profiles were refused before starting Chromium");

      vault.listen(port, "127.0.0.1");
      await once(vault, "listening");
      await exerciseDesktopVault(t, {
        platform: "Linux", origin, argsPath, outage,
        async startProfile(role) {
          const state = join(temp, role);
          await runLauncher(state);
          return profileFor(state);
        },
      });
    } finally {
      if (vault.listening) await closeHttpsServer(vault);
      await issuer.close();
      await rm(temp, { recursive: true, force: true, maxRetries: 6, retryDelay: 100 });
    }
  });
