import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { lstat, readFile } from "node:fs/promises";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { chromium } from "playwright";
import { activate, assertFocus, enterText } from "./browser-accessibility.mjs";

async function devToolsPort(profile) {
  for (let attempt = 0; attempt < 100; attempt++) {
    const data = await readFile(join(profile, "DevToolsActivePort"), "utf8").catch(error => {
      if (error.code !== "ENOENT") throw error;
      return "";
    });
    if (data.includes("\n")) return Number(data.split("\n")[0]);
    await delay(100);
  }
  assert.fail("The launched Chromium app did not start");
}

export function desktopSession({ origin, argsPath, startProfile }) {
  const browsers = [];
  async function launch(role) {
    const profile = await startProfile(role);
    const browser = await chromium.connectOverCDP("http://127.0.0.1:" + await devToolsPort(profile));
    browsers.push(browser);
    const args = (await readFile(argsPath, "utf8")).trimEnd().split("\n");
    assert.deepEqual(args, ["--user-data-dir=" + profile, "--no-first-run", "--app=" + origin + "/"]);
    const details = await lstat(profile);
    assert.equal(details.uid, process.getuid());
    assert.equal(details.mode & 0o077, 0);
    const [context] = browser.contexts();
    const [window] = context.pages();
    assert.ok(window, "The launcher must open an app window");
    await window.waitForURL(origin + "/", { timeout: 10_000 });
    return window;
  }

  async function close() {
    for (const browser of browsers) {
      const session = await browser.newBrowserCDPSession();
      await session.send("Browser.close");
      await browser.close();
    }
  }
  return { launch, close };
}

export async function exerciseDesktopVault(t, options) {
  const { launch, close } = desktopSession(options);
  try {
    await exerciseClientRecovery(t, { client: options.platform + " desktop", launch, outage: options.outage });
  } finally {
    await close();
  }
}

export async function activateEmergencyKit(page, passphrase) {
  await page.locator("#kit-settings > summary").click();
  await page.locator("#kit-form").getByLabel("Current vault passphrase", { exact: true }).fill(passphrase);
  await page.getByRole("button", { name: "Generate emergency kit" }).click();
  await assertFocus(page.getByRole("button", { name: "View recovery code" }));
  // Observe both operations immediately so a failed download cannot reject
  // outside the test and leave its loopback server running into the next case.
  const [download] = await Promise.all([
    page.waitForEvent("download"),
    activate(page, page.getByRole("button", { name: "Download emergency kit" })),
  ]);
  const code = /^Recovery code: (OP1-[A-Za-z0-9_-]{43})$/m.exec(
    await readFile(await download.path(), "utf8"),
  )?.[1];
  assert.ok(code);
  const saved = page.getByRole("checkbox", { name: "I saved this kit where I can reach it without openPass." });
  await assertFocus(saved);
  assert.equal(await saved.isChecked(), false);
  await page.keyboard.press("Space");
  assert.equal(await saved.isChecked(), true);
  await activate(page, page.getByRole("button", { name: "Activate saved kit" }));
  await page.getByText("An emergency kit is active.", { exact: true }).waitFor();
  return code;
}

export async function recoverWithKit(page, code, newPassphrase) {
  await page.locator("#passphrase-help > summary").click();
  const recovery = page.locator("#recovery-form");
  await recovery.getByLabel("Emergency kit code", { exact: true }).fill(code);
  await recovery.getByLabel("New vault passphrase", { exact: true }).fill(newPassphrase);
  await recovery.getByLabel("Repeat new vault passphrase", { exact: true }).fill(newPassphrase);
  await page.getByRole("button", { name: "Recover vault", exact: true }).click();
  await page.getByText("Vault recovered. Unlock with your new passphrase.", { exact: true }).waitFor();
}

export async function selectPersonal(page, expectedState) {
  const menu = page.getByRole("button", { name: "Account menu", exact: true });
  await activate(page, menu);
  assert.equal(await page.innerText("#account-name"), "operator-synthetic");
  await activate(page, page.getByRole("button", { name: "Vaults", exact: true }));
  const picker = page.getByRole("dialog", { name: "Vaults" });
  await picker.waitFor();
  const selected = picker.locator('li [aria-current="true"]');
  assert.equal(await picker.locator("li").count(), 1);
  assert.match(await selected.innerText(), /Personal/);
  await picker.getByRole("button", { name: "Add vault" }).click();
  const add = page.getByRole("dialog", { name: "Add vault" });
  await add.getByText("Already added").waitFor();
  await add.getByRole("button", { name: "Back to vaults" }).click();
  await activate(page, selected);
  await picker.waitFor({ state: "hidden" });
  await assertFocus(menu);
  assert.equal(await page.innerText("#current-state"), expectedState);
  assert.equal(await page.isVisible("#unlocked"), expectedState === "Unlocked");
}

// Keep the original session open with protected content behind the picker.
// Recovery must clear the current document even if its owner never reloads.
export async function openPickerBeforeRecovery(page, passphrase, title, password) {
  await enterText(page, page.getByLabel("Vault passphrase", { exact: true }), passphrase);
  await activate(page, page.getByRole("button", { name: "Unlock", exact: true }));
  await activate(page, page.getByRole("button", { name: title, exact: true }));
  await activate(page, page.getByRole("button", { name: "Show password", exact: true }));
  await page.getByRole("button", { name: "Hide password", exact: true }).waitFor();
  await activate(page, page.getByRole("button", { name: "Personal, choose vault" }));
  await page.getByRole("dialog", { name: "Vaults" }).waitFor();
  assert.equal(await page.textContent("#profile-name"), "operator-synthetic");
  assert.ok(await page.textContent("#protected-fields dd") === password,
    "The original vault should still hold the saved password before recovery");
}

export async function checkRecoveryWhileOpen(page) {
  const endpoint = new URL("/v1/travel", page.url()).href;
  const monitoring = /\/v1\/vault\/[^/]+\/breach-monitoring$/;
  const [check] = await Promise.all([
    page.waitForResponse(r => r.request().method() === "GET" && r.status() === 401 &&
      (r.url() === endpoint || monitoring.test(r.url()))),
    page.clock.fastForward(30_001),
  ]);
  assert.equal(check.status(), 401);
  await page.getByText("Your session ended. Sign in again to unlock your vault.", { exact: true }).waitFor();
  await page.getByRole("link", { name: "Sign in", exact: true }).waitFor();
  assert.equal(await page.locator("dialog[open], #items button, #protected-fields dd").count(), 0);
  for (const id of ["account-name", "profile-name", "vault-account"]) {
    assert.equal(await page.textContent("#" + id), "");
  }
  for (const id of ["current-vault", "session-actions", "locked", "unlocked"]) {
    assert.equal(await page.isVisible("#" + id), false);
  }
}

async function reloadAndCheckSession(page, expected) {
  const url = new URL("/v1/session", page.url()).href;
  const [session] = await Promise.all([
    page.waitForResponse(response => response.url() === url && response.request().method() === "GET"),
    page.reload(),
  ]);
  assert.equal(session.status(), expected);
}

export async function exerciseClientRecovery(t, { client, launch, outage }) {
  const page = await launch("owner");
  const signIn = window => window.getByRole("link", { name: "Sign in", exact: true }).click();
  const passphrase = randomBytes(24).toString("base64url");
  const newPassphrase = randomBytes(24).toString("base64url");
  const password = randomBytes(24).toString("base64url");
  const title = client + " fixture";
  const passphraseInput = window => window.getByLabel("Vault passphrase", { exact: true });
  const login = window => window.getByRole("button", { name: title, exact: true });
  async function unlock(window, value) {
    await passphraseInput(window).fill(value);
    await window.getByRole("button", { name: "Unlock", exact: true }).click();
  }

  await signIn(page);
  await page.locator("#create-personal").click();
  await passphraseInput(page).fill(passphrase);
  await page.getByLabel("Repeat passphrase", { exact: true }).fill(passphrase);
  await page.getByRole("button", { name: "Create vault", exact: true }).click();
  await page.getByRole("button", { name: "New item", exact: true }).click();
  await page.locator("#title").fill(title);
  await page.locator("#item-field-website").fill(outage.website);
  await page.getByLabel("Password", { exact: true }).fill(password);
  await page.getByRole("button", { name: "Save item", exact: true }).click();
  await outage.verifyLookup(page);
  const search = page.getByRole("searchbox", { name: "Search items" });
  await search.fill("not the fixture");
  await page.locator("#empty-results").filter({ hasText: /^No matching items\.$/ }).waitFor();
  await search.fill(client);
  await login(page).waitFor();
  await selectPersonal(page, "Unlocked");
  await login(page).waitFor();
  await page.getByRole("button", { name: "Lock vault", exact: true }).click();
  await passphraseInput(page).waitFor();
  assert.equal(await login(page).isVisible(), false);
  await selectPersonal(page, "Locked");
  await page.getByRole("button", { name: "Unlock vault", exact: true }).click();
  await assertFocus(passphraseInput(page));
  assert.equal(await passphraseInput(page).inputValue(), "");
  await unlock(page, passphrase);
  await login(page).waitFor();
  t.diagnostic("The " + client + " signed in, saved and found the login, locked, and unlocked independently");

  const code = await activateEmergencyKit(page, passphrase);
  const replacement = await launch("replacement");
  await signIn(replacement);
  await passphraseInput(replacement).waitFor();
  await page.clock.install();
  await reloadAndCheckSession(page, 200);
  await passphraseInput(page).waitFor();

  await openPickerBeforeRecovery(page, passphrase, title, password);
  if (!outage.adapter) {
    // No default network route can leave the browser reporting offline even
    // while the signed-in vault and its policy endpoint are reachable.
    await page.evaluate(() => {
      Object.defineProperty(navigator, "onLine", { value: false, configurable: true });
    });
    assert.equal(await page.evaluate(() => navigator.onLine), false);
  }
  await recoverWithKit(replacement, code, newPassphrase);
  await checkRecoveryWhileOpen(page);
  t.diagnostic("Recovery closed the open Personal picker and cleared the original identity and password before reload");
  await reloadAndCheckSession(page, 401);
  await page.getByRole("link", { name: "Sign in", exact: true }).waitFor();
  assert.equal(await passphraseInput(page).isVisible(), false);
  assert.equal(await page.locator("#unlocked").isVisible(), false);
  assert.equal(await page.locator("#items button, #protected-fields dd").count(), 0);
  t.diagnostic("The original profile retained access after peer sign-in and lost it after recovery");

  await unlock(replacement, passphrase);
  await replacement.getByText("Could not unlock the vault. Check your vault passphrase and try again.", { exact: true }).waitFor();
  await unlock(replacement, newPassphrase);
  await login(replacement).click();
  await outage.verifyLookup(replacement);
  await replacement.getByRole("button", { name: "Show password", exact: true }).click();
  await replacement.getByRole("button", { name: "Hide password", exact: true }).waitFor();
  assert.ok(await replacement.locator("#protected-fields dd").textContent() === password,
    "Recovery must preserve the exact saved password");
  await replacement.click("#account-button");
  await replacement.getByRole("button", { name: "Sign out", exact: true }).click();
  await replacement.getByRole("link", { name: "Sign in", exact: true }).waitFor();
  await replacement.reload();
  await replacement.getByRole("link", { name: "Sign in", exact: true }).waitFor();
  t.diagnostic("Fresh-profile recovery preserved the exact saved login and sign-out survived a reload");
}
