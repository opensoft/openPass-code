#!/usr/bin/env node
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { existsSync } from "node:fs";
import { lstat, mkdir } from "node:fs/promises";
import { homedir } from "node:os";
import { isAbsolute, join } from "node:path";

function launchOrigin(arguments_) {
  const [flag, address] = arguments_;
  const input = arguments_.length === 0 ? "https://127.0.0.1:8443" : address;
  const url = URL.parse(input ?? "");
  if ((arguments_.length !== 0 && (arguments_.length !== 2 || flag !== "--origin"))
      || url?.protocol !== "https:" || url.hostname !== "127.0.0.1" || url.port === "0"
      || (input !== url.origin && input !== url.origin + "/")) {
    throw new Error("Use --origin with your vault’s canonical HTTPS loopback origin, such as https://127.0.0.1:8443.");
  }
  return url;
}

async function linuxProfile(origin) {
  const configured = process.env.XDG_STATE_HOME ?? "";
  const state = isAbsolute(configured) ? configured : join(homedir(), ".local", "state");
  const digest = createHash("sha256").update(origin.href).digest("hex");
  const path = join(state, "openpass", "desktop", "profiles", digest);
  await mkdir(path, { recursive: true, mode: 0o700 });
  const details = await lstat(path);
  if (!details.isDirectory() || details.uid !== process.getuid() || (details.mode & 0o077) !== 0) {
    throw new Error("The openPass browser profile must be a private directory owned by the current user.");
  }
  return path;
}

const chromium = existsSync("/usr/local/bin/chromium") ? "/usr/local/bin/chromium" : "/usr/bin/chromium";

try {
  if (process.platform !== "linux") throw new Error("This launcher requires a Linux desktop.");
  const origin = launchOrigin(process.argv.slice(2));
  const profile = await linuxProfile(origin);
  const browser = spawn(chromium, ["--user-data-dir=" + profile, "--no-first-run", "--app=" + origin.href], {
    detached: true,
    stdio: "ignore",
  });
  await once(browser, "spawn");
  browser.unref();
} catch (error) {
  let message = error.message;
  if (error.code === "ENOENT" && error.path === chromium) {
    message = "Install Chromium from a system package that provides /usr/bin/chromium.";
  } else if (error.code) {
    message = "openPass could not prepare the browser profile or start Chromium.";
  }
  console.error(message);
  process.exitCode = 1;
}
