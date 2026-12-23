import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { test } from "node:test";
import { extensionId, origin, renewableVault } from "../fixtures/renewable-vault.mjs";

async function signIn(page) {
  await page.locator("#sign-in-link").click();
  await page.getByRole("link", { name: "Test operator" }).click();
}

async function sessionStatus(page) {
  return page.evaluate(async () => (await fetch("/v1/session", { cache: "no-store" })).status);
}

test("QA renewal leaves an idle vault locked and provider revocation ends an active session", { timeout: 60_000 }, async t => {
  const { provider, newPage, advance, errors } = await renewableVault(t);
  const page = await newPage();
  await page.goto(origin);
  await page.locator("#sign-in-link").waitFor();
  const binding = await page.evaluate(async () => {
    const { extensionId, vaultOrigin } = await import("./assets/extension-binding.mjs");
    return { extensionId, vaultOrigin };
  });
  assert.deepEqual(binding, { extensionId, vaultOrigin: origin });
  await page.getByRole("link", { name: "Help and support" }).click();
  assert.equal(page.url(), origin + "/help/");
  assert.equal(await page.locator("form, input").count(), 0);
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  await page.getByRole("link", { name: "Open the vault" }).click();
  await signIn(page);
  await page.locator('a[href="/help/#sign-in"]').click();
  assert.equal(page.url(), origin + "/help/#sign-in");
  assert.equal(await sessionStatus(page), 401);
  await page.getByRole("link", { name: "Open the vault" }).click();

  provider.state.allowed = true;
  await signIn(page);
  await page.locator("#create-personal").click();
  await page.getByRole("heading", { name: "Create your personal vault" }).waitFor();
  const passphrase = randomBytes(24).toString("base64url");
  await page.locator("#passphrase").fill(passphrase);
  await page.locator("#confirmation").fill(passphrase);
  await page.locator("#unlock").click();
  await page.locator("#unlocked").waitFor();
  assert.deepEqual(provider.state.grants, ["authorization_code", "authorization_code"]);

  const menu = page.getByRole("button", { name: "Account menu", exact: true });
  await menu.click();
  await page.getByRole("button", { name: "Vaults", exact: true }).click();
  const picker = page.getByRole("dialog", { name: "Vaults" });
  await picker.waitFor();
  await advance(page, 301_000);
  await page.getByText("Vault locked after inactivity.", { exact: true }).waitFor();
  assert.equal(await sessionStatus(page), 200);
  assert.equal(await page.locator("#unlocked").isVisible(), false);
  assert.equal(await page.locator("#passphrase").inputValue(), "");
  assert.equal(provider.state.grants.at(-1), "refresh_token");
  assert.equal(await picker.isVisible(), false);
  assert.equal(await page.innerText("#current-state"), "Locked");
  assert.equal(await page.textContent("#account-name"), "QA operator");
  await page.getByRole("button", { name: "Unlock vault", exact: true }).click();
  assert.equal(await page.evaluate(() => document.activeElement.id), "passphrase");
  assert.equal(await page.isVisible("#unlocked"), false);
  await page.locator("#passphrase").fill(passphrase);
  await page.locator("#unlock").click();
  await page.locator("#unlocked").waitFor();

  // Expire the renewed assertion while keyboard activity keeps the vault open.
  await advance(page, 240_000);
  await page.keyboard.press("Tab");
  assert.equal(await page.locator("#unlocked").isVisible(), true);
  await menu.click();
  await page.getByRole("button", { name: "Account", exact: true }).click();
  const profile = page.getByRole("dialog", { name: "Account" });
  await profile.getByText("QA operator", { exact: true }).waitFor();
  provider.state.allowed = false;
  await advance(page, 61_000);
  await page.getByText("Your session ended. Sign in again to unlock your vault.", { exact: true }).waitFor();
  assert.equal(await page.locator("#unlocked").isVisible(), false);
  assert.equal(await profile.isVisible(), false);
  assert.equal(await menu.isVisible(), false);
  assert.equal(await page.isVisible("#current-vault"), false);
  for (const id of ["profile-name", "account-name", "vault-account"]) {
    assert.equal(await page.textContent("#" + id), "");
  }
  assert.equal(await sessionStatus(page), 401);
  assert.deepEqual(provider.state.grants, ["authorization_code", "authorization_code", "refresh_token", "refresh_token"]);
  assert.equal(provider.state.unexpected, undefined);
  assert.deepEqual(errors, []);
});
