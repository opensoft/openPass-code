import { createHash } from "node:crypto";
import { execFile } from "node:child_process";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { chromium } from "playwright";

const launcher = fileURLToPath(new URL("../../../desktop/linux/openpass-desktop.mjs", import.meta.url));
const exec = promisify(execFile);

export function linuxLauncher(temp, origin, fixturePin) {
  const argsPath = join(temp, "browser-args");
  const env = {
    ...process.env,
    OPENPASS_FIXTURE_CHROMIUM: chromium.executablePath(),
    OPENPASS_FIXTURE_SPKI: fixturePin, OPENPASS_FIXTURE_ARGS: argsPath,
  };
  const expectedDigest = createHash("sha256").update(origin + "/").digest("hex");
  const profileFor = state => join(state, "openpass", "desktop", "profiles", expectedDigest);
  const runLauncher = (state, address = origin) => exec(launcher, ["--origin", address], {
    env: { ...env, XDG_STATE_HOME: state }, timeout: 8000,
  });
  return {
    origin, argsPath, profileFor, runLauncher,
    async startProfile(role) {
      const state = join(temp, role);
      await runLauncher(state);
      return profileFor(state);
    },
  };
}
