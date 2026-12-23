import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { connect, createServer } from "node:net";
import { test } from "node:test";
import { webkit } from "playwright";
import { createDesktopVaultFixture } from "../fixtures/desktop-vault.mjs";
import { closeHttpsServer } from "../fixtures/oidc-issuer.ts";
import { requireHostedMac, safariDriver, webKitDriver, waitFor } from "../fixtures/safari-driver.mjs";
import { voiceOver } from "../fixtures/safari-voiceover.mjs";
import { unreachableWallet } from "../fixtures/unreachable-wallet.mjs";

const mode = process.env.OPENPASS_TEST_SAFARI;
assert.ok(["webkit", "safari", "voiceover"].includes(mode), "Select webkit, safari or voiceover explicitly");
if (mode !== "webkit") requireHostedMac();
const site = "https://login.example.test";
const secret = () => randomBytes(24).toString("base64url");

async function startFixture(t, outage) {
  const { vault, port, origin, issuer } = await createDesktopVaultFixture("safari", { adapter: outage?.adapter });
  issuer.setClaims({ exp: Math.floor(Date.now() / 1000) + 900 });
  t.after(issuer.close);
  let writes = 0;
  vault.prependListener("request", request => {
    if (request.method === "PUT" && request.headers["x-openpass-write"] === "offline") writes++;
  });
  vault.listen(0, "127.0.0.1");
  await once(vault, "listening");
  const link = startVaultLink(vault.address().port);
  t.after(async () => {
    await link.close();
    await closeHttpsServer(vault);
  });
  link.server.listen(port, "127.0.0.1");
  await once(link.server, "listening");
  return { origin, link, writes: () => writes };
}

function vaultUI(driver) {
  const { evaluate, click, type } = driver;
  const visible = selector => evaluate(s => !!document.querySelector(s)?.getClientRects().length, selector);
  const show = selector => waitFor(selector, () => visible(selector));
  const text = (selector, expected) => waitFor(selector + " text", () => evaluate(
    ([s, value]) => document.querySelector(s)?.textContent.trim() === value, [selector, expected],
  ));
  async function unlock(value, create = false) {
    if (create) await click("#create-personal");
    await type("#passphrase", value);
    if (create) await type("#confirmation", value);
    await click("#unlock");
    await show("#unlocked");
  }
  async function select(title, online = true) {
    const index = await waitFor("saved item", () => evaluate(name => [...document.querySelectorAll("#items button")]
      .findIndex(button => button.textContent.trim() === name) + 1, title));
    await click("#items li:nth-child(" + index + ") button");
    if (online) await text("#item-title", title);
  }
  async function reveal(record) {
    if (!await visible("#protected-fields")) await click("#show");
    await waitFor("exact password readback", () => evaluate(value =>
      [...document.querySelectorAll("#protected-fields dd")].some(field => field.textContent === value), record.password));
  }
  return { ...driver, visible, show, text, unlock, select, reveal };
}

async function checkWallet(ui, outage) {
  if (outage) {
    await ui.text("#wallet-passkey-indicator", "OpenWallet unavailable");
    outage.assertLookup();
  } else {
    await ui.click("#wallet-passkey > summary");
    await ui.text("#wallet-passkey-status", "OpenWallet handoff is unavailable.");
    await ui.text("#wallet-passkey-indicator", "");
    await ui.click("#wallet-passkey > summary");
  }
  assert.equal(await ui.evaluate(() => ["use", "confirm", "link", "form"].every(
    action => document.getElementById("wallet-passkey-" + action).hidden)), true);
}

async function createLogin(ui, origin, passphrase, hear, outage) {
  await ui.open(origin);
  await ui.show("#sign-in-link");
  await hear("sign in", () => ui.evaluate(() => document.querySelector("#sign-in-link").focus()));
  assert.equal(await ui.evaluate(() => window.isSecureContext && !!crypto.subtle), true);
  await ui.click("#sign-in-link");
  await ui.unlock(passphrase, true);
  const record = { title: "Standalone login", password: secret() };
  await ui.click("#add");
  await ui.type("#title", record.title);
  await ui.type("#item-field-username", "safari-fixture@example.test");
  await ui.type("#item-field-website", site + "/signin");
  await ui.type("#item-field-password", record.password);
  await ui.click("#item-form button[type=submit]");
  await ui.text("#item-title", record.title);
  await checkWallet(ui, outage);
  await hear("no matching items", () => ui.type("#search", "unmatched"));
  await ui.text("#empty-results", "No matching items.");
  await ui.text("#search-announcement", "No matching items.");
  await ui.type("#search", "standalone");
  await ui.text("#empty-results", "1 matching item.");
  await ui.text("#search-announcement", "1 matching item.");
  await hear("vault locked", () => ui.click("#lock"));
  await ui.text("#status", "Vault locked.");
  await ui.text("#search-announcement", "");
  assert.equal(await ui.visible("#items button"), false);
  await ui.unlock(passphrase);
  await ui.select(record.title);
  await checkWallet(ui, outage);
  await ui.reveal(record);
  outage?.assertNoFurtherRequests();
  return record;
}

async function recover(ui, origin, passphrase, record, outage) {
  await ui.click("#kit-settings > summary");
  await ui.type("#kit-passphrase", passphrase);
  await ui.click("#kit-form button[type=submit]");
  await ui.click("#kit-view");
  const code = await waitFor("synthetic kit", () => ui.evaluate(() => {
    const value = document.querySelector("#kit-code")?.value;
    return /^OP1-[A-Za-z0-9_-]{43}$/.test(value) ? value : false;
  }));
  await ui.click("#kit-confirm-saved");
  await ui.click("#kit-activate");
  await ui.text("#kit-status", "An emergency kit is active.");
  await ui.open(origin);
  await ui.click("#sign-in-link");
  await ui.click("#passphrase-help > summary");
  const replacement = secret();
  await ui.type("#recovery-code", code);
  await ui.type("#recovery-next", replacement);
  await ui.type("#recovery-confirmation", replacement);
  await ui.click("#recovery-form button[type=submit]");
  await ui.text("#status", "Vault recovered. Unlock with your new passphrase.");
  await ui.type("#passphrase", passphrase);
  await ui.click("#unlock");
  await ui.text("#status", "Could not unlock the vault. Check your vault passphrase and try again.");
  await ui.unlock(replacement);
  await ui.select(record.title);
  await checkWallet(ui, outage);
  await ui.reveal(record);
  await ui.click("#account-button");
  await ui.click("#sign-out");
  await ui.show("#sign-in-link");
  assert.equal(await ui.evaluate(() => document.querySelector("#status").textContent === "Signed out of openPass."), true);
  await ui.reload();
  await ui.show("#sign-in-link");
  assert.equal(await ui.visible("#items button"), false);
  outage?.assertNoFurtherRequests();
}

function startVaultLink(upstreamPort) {
  let connected = true;
  let blocked = 0;
  const sockets = new Set();
  const server = createServer(browser => {
    if (!connected) {
      blocked++;
      browser.destroy();
      return;
    }
    const vault = connect(upstreamPort, "127.0.0.1");
    for (const [socket, peer] of [[browser, vault], [vault, browser]]) {
      sockets.add(socket);
      socket.on("error", () => peer.destroy());
      socket.on("close", () => {
        sockets.delete(socket);
        peer.destroy();
      });
    }
    browser.pipe(vault);
    vault.pipe(browser);
  });
  function setConnected(value) {
    connected = value;
    if (!value) for (const socket of sockets) socket.destroy();
  }
  return {
    server, setConnected,
    blockedCount: () => blocked,
    async close() {
      setConnected(false);
      if (server.listening) await new Promise(resolve => server.close(resolve));
    },
  };
}

async function editOffline(ui, fixture, passphrase, record, draft, first) {
  await ui.click("#account-button");
  await ui.click('a[href="/offline/"]');
  await ui.text("#unlock", first ? "Enable offline access" : "Unlock offline vault");
  await ui.unlock(passphrase);
  await waitFor("offline service worker", () => ui.evaluate(() => !!navigator.serviceWorker.controller));
  const blocked = fixture.link.blockedCount();
  fixture.link.setConnected(false);
  try {
    assert.equal(await reachable(ui), false);
    assert.ok(fixture.link.blockedCount() > blocked, "The local HTTPS fixture must actually lose connectivity");
    await ui.reload();
    await ui.unlock(passphrase);
    await ui.select(record.title, false);
    await ui.click("#show-protected");
    await waitFor("offline password", () => ui.evaluate(value => document.querySelector("#password")?.value === value,
      record.password));
    await ui.type("#title", draft.title);
    await ui.type("#password", draft.password);
    await ui.click("#save-local");
    await ui.text("#drafts button", draft.title + " · Pending sync");
    await verifyStoredDraft(ui, draft);
    await ui.click("#lock");
    assert.equal(await ui.visible("#password"), false);
    await ui.unlock(passphrase);
    await ui.text("#drafts button", draft.title + " · Pending sync");
    await ui.click("#sync");
    await ui.text("#status", "Connect to the vault service to sync. Local edits are still stored.");
    await verifyStoredDraft(ui, draft);
  } finally {
    fixture.link.setConnected(true);
  }
}

async function verifyStoredDraft(ui, draft, suspended = false) {
  const sealed = await ui.evaluate(async ({ title, password, suspended }) => {
    const { readOffline } = await import(new URL("/assets/offline-cache.mjs", location.origin).href);
    const cached = await readOffline();
    const serialized = JSON.stringify(cached);
    return cached?.drafts.length === 1 && !serialized.includes(title) && !serialized.includes(password) &&
      (!suspended || cached.checkedAt === null);
  }, { ...draft, suspended });
  assert.equal(sealed, true, "Encrypted local edit must survive without plaintext");
}

function reachable(ui) {
  return ui.evaluate(() => fetch("/v1/session", { cache: "no-store" }).then(response => response.ok, () => false));
}

async function reconnect(ui, fixture, count) {
  assert.equal(await reachable(ui), true);
  // The test closes only the vault's loopback connection, so the OS itself remains online.
  await ui.evaluate(() => window.dispatchEvent(new Event("online")));
  assert.equal(await ui.visible("#unlocked"), false);
  assert.equal(await ui.visible("#password"), false);
  await ui.show("#passphrase");
  await waitFor("offline unlock focus", () => ui.evaluate(() => document.activeElement?.id === "passphrase"));
  assert.equal(fixture.writes(), count);
}

async function syncOnce(ui, fixture, count, passphrase, draft) {
  await reconnect(ui, fixture, count);
  await ui.text("#unlock", "Unlock offline vault");
  await verifyStoredDraft(ui, draft);
  await ui.unlock(passphrase);
  await ui.text("#drafts button", draft.title + " · Pending sync");
  assert.equal(fixture.writes(), count);
  await ui.click("#sync");
  await ui.text("#status", "Synced with the online vault.");
  assert.equal(fixture.writes(), count + 1);
  assert.equal(await ui.visible("#drafts button"), false);
  await ui.click('a[href="/"]');
  await ui.unlock(passphrase);
  await ui.select(draft.title);
  await ui.reveal(draft);
}

// Use the standalone UI in a different browser profile to edit and remove access.
// Restore loopback before using that profile, but deliver the reconnect event to the original only later.
async function openManager(t, origin, passphrase) {
  const browser = await webkit.launch({ headless: true });
  t.after(() => browser.close());
  const page = await browser.newPage({ ignoreHTTPSErrors: true });
  page.setDefaultTimeout(10_000);
  await page.goto(origin);
  await page.locator("#sign-in-link").click();
  await page.locator("#passphrase").fill(passphrase);
  await page.locator("#unlock").click();
  await page.locator("#unlocked").waitFor();
  return page;
}

async function recoverConflict(ui, fixture, manager, passphrase, saved) {
  const draft = { title: "Recovered edit", password: secret() };
  const remote = { title: "Login edited from another profile", password: saved.password };
  await editOffline(ui, fixture, passphrase, saved, draft, false);
  await manager.getByRole("button", { name: saved.title, exact: true }).click();
  await manager.locator("#edit").click();
  await manager.locator("#title").fill(remote.title);
  await manager.locator("#item-form button[type=submit]").click();
  await manager.getByRole("heading", { name: remote.title, exact: true }).waitFor();

  await ui.click("#sync");
  await ui.text("#status", "Sync finished. Review the preserved conflicts under Local edits.");
  await ui.text("#drafts button", draft.title + " · Conflict");
  await waitFor("conflicting local edit", async () => {
    if (await ui.visible("#recover") && await ui.evaluate(name =>
      document.querySelector("#editor-title")?.textContent === name, draft.title)) return true;
    await ui.click("#drafts button");
    return false;
  });
  await ui.click("#show-protected");
  await waitFor("conflicting password", () => ui.evaluate(password =>
    document.querySelector("#password")?.value === password, draft.password));
  await ui.click("#recover");
  await ui.text("#drafts button", draft.title + " · Pending sync");
  await ui.click("#sync");
  await ui.text("#status", "Synced with the online vault.");
  await ui.click('a[href="/"]');
  await ui.unlock(passphrase);
  for (const item of [remote, draft]) {
    await ui.select(item.title);
    await ui.reveal(item);
  }
  return draft;
}

async function removeEnrollment(ui, fixture, manager, passphrase, saved) {
  const draft = { title: "Pending removal", password: secret() };
  const before = fixture.writes();
  await editOffline(ui, fixture, passphrase, saved, draft, false);
  await manager.click("#account-button");
  await manager.locator('a[href="/offline/"]').click();
  const remove = manager.getByRole("button", { name: /^Remove browser / });
  await remove.waitFor();
  assert.equal(await remove.count(), 1);
  manager.once("dialog", dialog => { void dialog.accept(); });
  await remove.click();
  await remove.waitFor({ state: "hidden" });

  await reconnect(ui, fixture, before);
  await ui.text("#unlock", "Enroll this browser again");
  await ui.text("#status", "This browser was removed from trusted offline access. Enroll it again to use its encrypted local edits.");
  await verifyStoredDraft(ui, draft, true);
  fixture.link.setConnected(false);
  try {
    await ui.reload();
    await ui.text("#status", "Connect and sign in to enable or renew offline access.");
    assert.equal(await ui.visible("#offline-unlock"), false);
    await verifyStoredDraft(ui, draft, true);
  } finally {
    fixture.link.setConnected(true);
  }
  await ui.click('a[href="/"]');
  await ui.unlock(passphrase);
  await ui.select(saved.title);
  await ui.reveal(saved);
  assert.equal(fixture.writes(), before);
}

async function exerciseOffline(t, ui, fixture, passphrase, record) {
  const synced = { title: "Synced login", password: secret() };
  await editOffline(ui, fixture, passphrase, record, synced, true);
  await syncOnce(ui, fixture, 0, passphrase, synced);
  t.diagnostic("Loopback outage preserved the encrypted edit. Reconnect and unlock made no write before explicit sync");
  const manager = await openManager(t, fixture.origin, passphrase);
  const recovered = await recoverConflict(ui, fixture, manager, passphrase, synced);
  t.diagnostic("The remote login and recovered local edit preserved both exact passwords");
  await removeEnrollment(ui, fixture, manager, passphrase, recovered);
  t.diagnostic("The owner removed the enrollment. Reconnect suspended offline unlock without submitting the queued edit");
  return recovered;
}

for (const offline of mode === "voiceover" ? [false] : [false, true]) {
  const label = offline ? "with enrolled openWallet unreachable" : "without openWallet";
  test(mode + " standalone sign-in, search, lock and recovery " + label, { timeout: 150_000 }, async t => {
    const outage = offline ? unreachableWallet(site) : undefined;
    const fixture = await startFixture(t, outage);
    const speech = mode === "voiceover";
    const hear = speech ? await voiceOver(t) : (_marker, action) => action();
    const ui = vaultUI(mode === "webkit" ? await webKitDriver(t) : await safariDriver(t, speech));
    const passphrase = secret();
    let record = await createLogin(ui, fixture.origin, passphrase, hear, outage);
    t.diagnostic("Saved, searched, locked, unlocked and verified the synthetic login");
    if (!speech) record = await exerciseOffline(t, ui, fixture, passphrase, record);
    await recover(ui, fixture.origin, passphrase, record, outage);
    t.diagnostic("A fresh profile recovered the exact password, rejected the old passphrase and stayed signed out on reload");
  });
}
