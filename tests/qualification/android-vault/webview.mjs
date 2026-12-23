import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { _android } from "playwright";

const execute = promisify(execFile);
const application = "one.opensoft.openpass.webviewtest";
const builder = fileURLToPath(new URL("./build_loopback.py", import.meta.url));

export async function launchWebView(t, { origin, fixtureCert, failures }) {
  const { ANDROID_ADB_SERVER_PORT: server, OPENPASS_WEBVIEW_AVD: avd, OPENPASS_WEBVIEW_SERIAL: serial } = process.env;
  assert.match(avd, /^OpenPass_A03_[a-zA-Z0-9_-]+$/);
  assert.match(serial, /^emulator-\d+$/);
  assert.match(server, /^\d{4,5}$/);
  assert.ok(Number(server) > 1023 && Number(server) < 65536 && Number(server) !== 5037);
  const port = new URL(origin).port;
  assert.equal(origin, "https://127.0.0.1:" + port);
  const sdk = process.env.ANDROID_HOME;
  const cli = join(sdk, "platform-tools", process.platform === "win32" ? "adb.exe" : "adb");
  async function command(...args) {
    return (await execute(cli, ["-P", server, ...args], { timeout: 30_000, windowsHide: true })).stdout.trim();
  }
  const adb = (...args) => command("-s", serial, ...args);
  async function verify() {
    // Never attach Playwright to the workstation's normal ADB server.
    const devices = (await command("devices")).split(/[\r\n]+/).slice(1);
    assert.ok(devices.length === 1 && devices[0].trim() === serial + "\tdevice", "Use one disposable emulator");
    assert.equal((await adb("emu", "avd", "name")).split(/[\r\n]+/)[0], avd);
    assert.equal(await adb("shell", "getprop", "ro.kernel.qemu"), "1");
    assert.match(await adb("shell", "getprop", "ro.hardware"), /^ranchu/);
  }
  async function empty() {
    assert.equal(await adb("shell", "pm", "list", "packages", "one.opensoft.openpass"), "");
  }
  await verify();
  await empty();
  const directory = await mkdtemp(join(tmpdir(), "openpass-webview-"));
  let installed = false;
  let reversed = false;
  let device;
  const socket = "tcp:" + port;
  t.after(async () => {
    try {
      await device?.close();
    } finally {
      await verify();
      try {
        if (installed) assert.equal(await adb("uninstall", application), "Success");
      } finally {
        if (reversed) await adb("reverse", "--remove", socket);
      }
      await empty();
      assert.ok(!(await adb("reverse", "--list")).split(/\s+/).includes(socket));
    }
  });
  try {
    await writeFile(join(directory, "fixture.pem"), fixtureCert, { flag: "wx" });
    await execute(process.platform === "win32" ? "python" : "python3", ["-B", builder, directory, port],
      { timeout: 90_000, windowsHide: true });
    await verify();
    await empty();
    await adb("reverse", "--no-rebind", socket, socket);
    reversed = true;
    const result = await adb("install", "-t", "--no-incremental", join(directory, application + ".apk"));
    installed = result.split(/[\r\n]+/).includes("Success");
    assert.ok(installed, "Disposable shell installation failed");
  } finally {
    await rm(directory, { recursive: true, force: true, maxRetries: 4 });
  }
  await verify();
  await adb("shell", "am", "start", "-W", "-n", application + "/.Loopback");
  [device] = await _android.devices({ host: "127.0.0.1", port: Number(server), omitDriverInstall: true });
  assert.equal(device.serial(), serial);
  const view = await device.webView({ pkg: application }, { timeout: 15_000 });
  const page = await view.page();
  page.on("pageerror", error => failures.push(error.name));
  page.setDefaultTimeout(10_000);
  await page.waitForURL(origin + "/");
  await page.waitForSelector("#sign-in-link");
  assert.ok(await page.evaluate(() => window.isSecureContext && !window.openPassDevice));
  t.diagnostic("Android WebView " + await page.evaluate(() => /Chrome\/([\d.]+)/.exec(navigator.userAgent)?.[1]));
  return page;
}

// The keyboard can resize the WebView several frames after focus changes.
// Wait for the viewport and the center of the intended control to settle
// together. The single touch below must reach that control without retries.
function stableCenter(state) {
  const { target } = state;
  const rect = target.getBoundingClientRect();
  const x = rect.x + rect.width / 2;
  const y = rect.y + rect.height / 2;
  if (y < 0 || y >= visualViewport.height) target.scrollIntoView({ block: "center" });
  const signature = [x, y, innerHeight, visualViewport.height, visualViewport.offsetTop].join(",");
  if (signature !== state.last || !target.contains(document.elementFromPoint(x, y))) {
    state.last = signature;
    state.since = performance.now();
    return false;
  }
  return performance.now() - state.since >= 250 && { x, y };
}

export async function tapInWebView(page, selector, destination) {
  const button = typeof selector === "string" ? page.locator(selector) : selector;
  await button.click({ trial: true });
  const receipt = await button.evaluateHandle(target => {
    const state = { target, clicked: false, touched: false };
    const once = { once: true, capture: true, passive: true };
    target.addEventListener("touchstart", event => { state.touched = event.isTrusted; }, once);
    target.addEventListener("click", event => { state.clicked = event.isTrusted; }, once);
    return state;
  });
  const session = await page.context().newCDPSession(page);
  let point;
  try {
    point = await (await page.waitForFunction(stableCenter, receipt)).jsonValue();
    await session.send("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [point] });
    await session.send("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
    // A full navigation destroys the receipt with the old document.
    // Require the exact destination instead, using the same single touch.
    if (destination) await page.waitForURL(destination);
    else await page.waitForFunction(state => state.touched && state.clicked, receipt);
  } catch (cause) {
    if (destination) throw new Error("Android WebView destination did not open", { cause });
    const detail = await receipt.evaluate(state => ({
      touched: state.touched, clicked: state.clicked, last: state.last,
      height: visualViewport.height, offset: visualViewport.offsetTop, scale: visualViewport.scale,
      y: state.target.getBoundingClientRect().y,
    }));
    throw new Error("Android WebView tap failed for " + selector + " " + JSON.stringify({ point, detail }), { cause });
  } finally {
    await receipt.dispose();
    await session.detach();
  }
}
