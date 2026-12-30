import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { test } from "node:test";
import { origin, renewableVault } from "../fixtures/renewable-vault.mjs";

async function createPersonal(page, passphrase) {
  await page.goto(origin);
  await page.locator("#sign-in-link").click();
  await page.getByRole("link", { name: "Test operator" }).click();
  await page.locator("#create-personal").click();
  await page.locator("#passphrase").fill(passphrase);
  await page.locator("#confirmation").fill(passphrase);
  await page.locator("#unlock").click();
  await page.locator("#unlocked").waitFor();
}

test("Personal unlock restores a pending upgrade notice without changing the saved login", { timeout: 60_000 }, async t => {
  const { provider, newPage, errors } = await renewableVault(t);
  provider.state.allowed = true;
  const page = await newPage();
  const passphrase = randomBytes(24).toString("base64url");
  await createPersonal(page, passphrase);

  const previousPassword = randomBytes(24).toString("base64url");
  await page.getByRole("button", { name: "New item", exact: true }).click();
  await page.locator("#title").fill("Synthetic upgrade login");
  await page.getByRole("textbox", { name: "Username", exact: true }).fill("owner@example.test");
  await page.getByRole("textbox", { name: "Website", exact: true }).fill("https://example.test/account");
  await page.locator("#item-field-password").fill(previousPassword);
  await page.getByRole("button", { name: "Save item", exact: true }).click();
  await page.getByRole("heading", { name: "Synthetic upgrade login", exact: true }).waitFor();

  const seeded = await page.evaluate(async ({ passphrase, previousPassword }) => {
    const [{ unlockKey, sealUpgradePending }, vault, session] = await Promise.all([
      import("./assets/crypto.mjs"),
      fetch("/v1/vault").then(response => response.json()),
      fetch("/v1/session").then(response => response.json()),
    ]);
    const [item] = await fetch("/v1/vault/" + vault.id + "/items").then(response => response.json());
    const key = await unlockKey(vault.id, vault.key, passphrase);
    const target = { id: item.id, version: item.version, account: "owner@example.test",
      origin: "https://example.test", adapterId: "synthetic-site", adapterVersion: "1" };
    const sealed = await sealUpgradePending(key, vault.id, target,
      { previousPassword, candidatePassword: "candidate-synthetic-password-123", stage: "submitted-unverified" });
    const response = await fetch("/v1/vault/" + vault.id + "/upgrade-pending", {
      method: "POST", headers: { "Content-Type": "application/json", "x-csrf-token": session.csrf },
      body: JSON.stringify({ item: item.id, expectedVersion: item.version, sealed }),
    });
    return { status: response.status, version: item.version };
  }, { passphrase, previousPassword });
  assert.deepEqual(seeded, { status: 201, version: 1 });

  let writes = 0;
  page.on("request", request => {
    if (request.method() !== "GET" && /\/(items|upgrade-pending)(\/|$)/.test(new URL(request.url()).pathname)) writes++;
  });
  await page.getByRole("button", { name: "Lock vault", exact: true }).click();
  assert.equal(await page.locator("#upgrade-review").isVisible(), false);
  await page.locator("#passphrase").fill(passphrase);
  await page.locator("#unlock").click();
  await page.locator("#upgrade-review").waitFor({ state: "visible" });
  const notice = await page.locator("#upgrade-review-message").innerText();
  assert.match(notice, /site's result is not confirmed/i);
  assert.equal(notice.includes(previousPassword), false);
  assert.equal(notice.includes("candidate-synthetic-password-123"), false);
  await page.getByRole("button", { name: "Review saved login" }).click();
  assert.equal(await page.locator("#item-title").innerText(), "Synthetic upgrade login");
  await page.getByRole("button", { name: "Lock vault", exact: true }).click();
  assert.equal(await page.locator("#upgrade-review").isVisible(), false);

  await page.route("**/upgrade-pending", route => route.fulfill({ status: 503, json: {} }));
  await page.locator("#passphrase").fill(passphrase);
  await page.locator("#unlock").click();
  await page.locator("#upgrade-review").waitFor({ state: "visible" });
  assert.match(await page.locator("#upgrade-review-message").innerText(), /could not check/i);
  assert.equal(writes, 0);
  assert.deepEqual(errors, []);
});

test("unqualified Personal logins stay guided with no batch approval or site write", { timeout: 60_000 }, async t => {
  const { provider, newPage, errors } = await renewableVault(t);
  provider.state.allowed = true;
  const page = await newPage();
  const passphrase = randomBytes(24).toString("base64url");
  await createPersonal(page, passphrase);
  const password = randomBytes(24).toString("base64url");
  await page.getByRole("button", { name: "New item", exact: true }).click();
  await page.locator("#title").fill("Guided fixture");
  await page.getByRole("textbox", { name: "Username", exact: true }).fill("guided@example.test");
  await page.getByRole("textbox", { name: "Website", exact: true }).fill("https://example.test/account");
  await page.locator("#item-field-password").fill(password);
  await page.getByRole("button", { name: "Save item", exact: true }).click();
  await page.getByRole("heading", { name: "Guided fixture", exact: true }).waitFor();

  let writes = 0;
  page.on("request", request => {
    if (!["GET", "HEAD"].includes(request.method())) writes++;
  });
  await page.locator("#upgrade-planner > summary").click();
  await page.getByRole("button", { name: "Review saved logins" }).click();
  await page.getByText("No qualified automatic site flow is available for these logins.", { exact: false }).waitFor();
  assert.equal(await page.locator("#upgrade-approval").isVisible(), false);
  assert.equal(await page.locator("#upgrade-guided > li").count(), 1);
  assert.match(await page.locator("#upgrade-guided").innerText(), /Guided fixture — guided@example.test/);
  assert.match(await page.locator("#upgrade-guided").innerText(), /No qualified automatic site flow/);
  const handoff = page.getByRole("link", { name: "Open saved site for a guided change" });
  assert.equal(await handoff.getAttribute("href"), "https://example.test");
  assert.equal(await handoff.getAttribute("target"), "_blank");
  assert.equal(await handoff.getAttribute("rel"), "noopener noreferrer");
  assert.equal((await page.locator("#upgrade-planner").innerText()).includes(password), false);
  await page.locator("#upgrade-guided button").click();
  assert.equal(await page.locator("#item-title").innerText(), "Guided fixture");
  assert.equal(writes, 0);
  await page.getByRole("button", { name: "Lock vault", exact: true }).click();
  assert.equal(await page.locator("#upgrade-guided > li").count(), 0);
  assert.deepEqual(errors, []);
});
