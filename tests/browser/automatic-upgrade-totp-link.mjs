import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { test } from "node:test";
import { origin, renewableVault } from "../fixtures/renewable-vault.mjs";

test("unlocked owner explicitly links a code to one saved login and must revisit a changed account",
  { timeout: 60_000 }, async t => {
    const { provider, newPage, errors } = await renewableVault(t);
    provider.state.allowed = true;
    const page = await newPage();
    await page.goto(origin);
    await page.locator("#sign-in-link").click();
    await page.getByRole("link", { name: "Test operator" }).click();
    await page.locator("#create-personal").click();
    const passphrase = randomBytes(24).toString("base64url");
    await page.locator("#passphrase").fill(passphrase);
    await page.locator("#confirmation").fill(passphrase);
    await page.locator("#unlock").click();
    await page.locator("#unlocked").waitFor();

    await page.getByRole("button", { name: "New item", exact: true }).click();
    await page.locator("#title").fill("Linked synthetic login");
    await page.locator("#item-field-username").fill("owner@example.test");
    await page.locator("#item-field-website").fill("https://example.test/account");
    await page.locator("#item-field-password").fill("fixture-password-123456");
    await page.getByRole("button", { name: "Save item", exact: true }).click();
    await page.getByRole("heading", { name: "Linked synthetic login", exact: true }).waitFor();

    await page.getByRole("button", { name: "New item", exact: true }).click();
    await page.locator("#item-type").selectOption("one-time-code");
    await page.locator("#title").fill("Linked synthetic code");
    await page.locator("#item-field-setupKey").fill("JBSWY3DPEHPK3PXP");
    const picker = page.locator("#otp-linked-login");
    const options = await picker.locator("option").allTextContents();
    assert.equal(options.length, 2);
    assert.match(options[1], /Linked synthetic login.*owner@example\.test.*https:\/\/example\.test/);
    const linkedId = await picker.locator("option").nth(1).getAttribute("value");
    await picker.selectOption(linkedId);
    await page.getByRole("button", { name: "Save item", exact: true }).click();
    await page.getByRole("heading", { name: "Linked synthetic code", exact: true }).waitFor();
    await page.getByRole("button", { name: "Edit", exact: true }).click();
    await page.getByRole("button", { name: "Edit protected fields", exact: true }).click();
    assert.equal(await picker.inputValue(), linkedId);
    await page.getByRole("button", { name: "Cancel", exact: true }).click();

    await page.getByRole("button", { name: "Linked synthetic login", exact: true }).click();
    await page.getByRole("button", { name: "Edit", exact: true }).click();
    await page.locator("#item-field-username").fill("other@example.test");
    await page.getByRole("button", { name: "Save item", exact: true }).click();
    await page.getByRole("heading", { name: "Linked synthetic login", exact: true }).waitFor();
    await page.getByRole("button", { name: "Linked synthetic code", exact: true }).click();
    await page.getByRole("button", { name: "Edit", exact: true }).click();
    await page.getByRole("button", { name: "Edit protected fields", exact: true }).click();
    assert.equal(await picker.inputValue(), "");
    assert.match(await picker.locator("option:checked").textContent(), /Linked login changed/);
    assert.deepEqual(errors, []);
  });
