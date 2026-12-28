import assert from "node:assert/strict";
import { createECDH, createHash, generateKeyPairSync, randomBytes, randomUUID, sign, X509Certificate } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { pathToFileURL } from "node:url";
import { test } from "node:test";
import { chromium, devices, firefox } from "playwright";
import { checkRecoveryWhileOpen, desktopSession, openPickerBeforeRecovery, recoverWithKit } from "../fixtures/desktop-app.mjs";
import { linuxLauncher } from "../linux/desktop/launcher.mjs";
import { windowsApproval } from "../windows/desktop/launcher-fixture.mjs";
import { createVaultServer } from "../../src/human-vault/server.ts";
import { createIdentityFixture } from "../fixtures/identity.ts";
import { reservePort } from "../fixtures/oidc.ts";
import { closeHttpsServer, createOidcTls, startOidcIssuer, trustedLoopbackFetch } from "../fixtures/oidc-issuer.ts";
import { restoreWithoutDeviceTrust } from "../fixtures/trusted-device-backup.mjs";
import { renewableVault, origin as qaOrigin } from "../fixtures/renewable-vault.mjs";
import { activate, assertFocus, enterText, scan } from "../fixtures/browser-accessibility.mjs";
import { unreachableWallet } from "../fixtures/unreachable-wallet.mjs";
import { setBackground, useInstalledAndroidDisplayMode } from "../fixtures/mobile-display.mjs";

// DeviceKeys stores one identity per provider binding and vault generation.
function simulatedIdentity() {
  const signing = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const exchange = createECDH("prime256v1");
  const device = { id: randomUUID(), agreement: exchange.generateKeys().toString("base64url"),
    signing: signing.publicKey.export({ type: "spki", format: "der" }).subarray(-65).toString("base64url") };
  return { device, signing, exchange };
}

// Test-only substitute for the signed Android client. No provider in product JS.
async function simulatePhone(page, login, missingHardware = false) {
  const identities = new Map();
  let cancel;
  await page.exposeFunction("simulateDevice", ({ action, scope, id, peer, nonce }) => {
    if (action === "login") return login();
    if (action === "create" && !identities.has(scope)) identities.set(scope, simulatedIdentity());
    const identity = identities.get(scope);
    if (action === "lookup" || action === "create") return identity?.device ?? {};
    assert.ok(identity && identity.device.id === id);
    if (action === "forget") return identities.delete(scope);
    assert.ok(action === "verify" || action === "verifyOnly");
    const { signing, exchange } = identity;
    if (cancel) { cancel = false; return null; }
    if (action === "verifyOnly") {
      assert.equal(peer, undefined);
      return { proof: sign("sha256", Buffer.from("openpass-verify-only-v1:" + nonce), signing.privateKey).toString("base64url") };
    }
    return { proof: sign("sha256", Buffer.from(nonce), signing.privateKey).toString("base64url"),
      shared: exchange.computeSecret(Buffer.from(peer, "base64url")).toString("base64url") };
  });
  await page.addInitScript(unsupported => {
    window.openPassDevice = {
      async postMessage(data) {
        const message = JSON.parse(data);
        if (unsupported && message.action !== "login") {
          if (message.action !== "lookup") throw new Error("Unexpected device operation");
          this.onmessage({ data: JSON.stringify({ request: message.request, unavailable: "hardware" }) });
          return;
        }
        const value = await window.simulateDevice(message);
        if (message.action === "lookup" && value) value.verifyOnly = true;
        this.onmessage({ data: JSON.stringify({ request: message.request, value }) });
      },
    };
  }, missingHardware);
  await page.reload();
  return () => { cancel = true; };
}

// Emulate only the Android intent boundary. The two browser contexts use
// separate cookies and the actual issuer, callback, return page and redemption.
async function signInPhone(newPage, origin, {
  missingHardware = false, provider, authTab = false, touch = false, phonePage, directoryFirst = false, firstProvider,
} = {}) {
  const phone = phonePage ?? await newPage({ hasTouch: touch });
  const external = await newPage();
  let attempt = 0;
  let initialChallenge;
  let authCallback = authTab ? "/auth/callback" : null;
  await phone.goto(origin);
  const cancelVerification = await simulatePhone(phone, async () => {
    const verifier = randomBytes(32).toString("base64url");
    const challenge = createHash("sha256").update(verifier).digest("base64url");
    if (++attempt === 1) {
      if (firstProvider) {
        initialChallenge = challenge;
        await external.goto(origin + "/auth/android/start/" + challenge);
        await external.getByRole("link", { name: firstProvider, exact: true }).click();
      }
      return null;
    }
    assert.ok(challenge !== initialChallenge, "An explicit retry must use a new app challenge");
    // Auth Tab delivers the callback's HTTPS redirect directly. Do not read the
    // fallback page's link or pass any provider session to the simulated phone.
    const callback = authCallback && external.waitForResponse(response =>
      response.url().startsWith(origin + authCallback + "?"));
    await external.goto(origin + "/auth/android/start/" + challenge);
    if (provider) await external.getByRole("link", { name: provider, exact: true }).click();
    if (callback) {
      const response = await callback;
      assert.equal(response.status(), 303);
      const target = new URL(await response.headerValue("location"), origin);
      assert.equal(target.origin + target.pathname + target.search, origin + "/auth/android/finish");
      assert.match(target.hash, /^#[a-zA-Z0-9_-]{43}$/);
      return { code: target.hash.slice(1), verifier };
    }
    const link = external.getByRole("link", { name: "Continue in openPass" });
    await link.waitFor();
    assert.equal(external.url(), origin + "/auth/android/finish");
    const target = new URL(await link.getAttribute("href"), origin);
    assert.equal(target.origin + target.pathname + target.search, origin + "/auth/android/return");
    assert.match(target.hash, /^#[a-zA-Z0-9_-]{43}$/);
    return { code: target.hash.slice(1), verifier };
  }, missingHardware);
  await phone.click("#sign-in-link");
  await phone.getByText(/Sign-in expired or was cancelled/).waitFor();
  assert.equal(await phone.isVisible("#locked"), false);
  if (firstProvider) {
    await external.getByRole("heading", { name: "Could not sign in" }).waitFor();
    await external.getByText(/return to the openPass app and tap Sign in/).waitFor();
    assert.equal(await external.locator('a[href^="/auth/"]').count(), 0);
    assert.equal(await sessionStatus(external), 401);
    assert.equal(await sessionStatus(phone), 401);
  }
  const redeemed = phone.waitForResponse("**/auth/android/redeem");
  await phone.click("#sign-in-link");
  assert.equal((await redeemed).status(), 200);
  await phone.waitForSelector(directoryFirst ? "#home-heading" : "#locked");
  assert.equal(phone.url(), origin + "/");
  assert.equal(await phone.isVisible("#unlocked"), false);
  assert.equal(await phone.isVisible("#device-unlock"), false);
  await external.goto(origin);
  await external.waitForSelector("#sign-in-link");
  return { phone, external, cancelVerification, useAuthTab(path, selected = provider) {
    authCallback = path;
    provider = selected;
  } };
}

// The native bridge still signs in when hardware key agreement is unavailable.
async function passphraseOnlyPhone(newPage, origin, secret) {
  const { phone, external } = await signInPhone(newPage, origin, { missingHardware: true });
  const deviceWrites = [];
  phone.on("request", request => {
    const path = new URL(request.url()).pathname;
    if (path.startsWith("/v1/trusted-devices/") && !path.endsWith("/list")) deviceWrites.push(path);
  });
  const reason = /secure hardware.*vault passphrase/i;
  const hint = phone.locator("#device-hint").filter({ hasText: reason });
  await hint.waitFor();
  assert.equal(await phone.isVisible("#ask-device"), false);
  assert.equal(await phone.isVisible("#device-unlock"), false);
  assert.equal(await phone.isEnabled("#unlock"), true);
  await phone.fill("#passphrase", secret);
  await phone.click("#unlock");
  await phone.getByRole("button", { name: "Device fixture", exact: true }).waitFor();
  await phone.click("#device-settings summary");
  await phone.locator("#device-settings p").filter({ hasText: reason }).waitFor();
  assert.equal(await phone.isVisible("#add-device"), false);
  assert.equal(await phone.isVisible("#find-pair"), true);
  await phone.click("#list-devices");
  await phone.waitForFunction(() => !document.getElementById("list-devices").disabled);
  assert.equal(await phone.isVisible("#add-device"), false);
  await phone.click("#lock");
  await hint.waitFor();
  assert.equal(await phone.isVisible("#ask-device"), false);
  assert.equal(await phone.isVisible("#device-unlock"), false);
  assert.deepEqual(deviceWrites, []);
  await phone.close();
  await external.close();
}

// Delay a real successful response after the browser has validated the pinned fixture.
// A lock or connection loss must invalidate any earlier authorization in flight.
async function holdAccessCheck(page, buttonId, ordinal, action = "check") {
  await page.evaluate(({ buttonId, ordinal, action }) => {
    const send = window.fetch;
    const button = document.getElementById(buttonId);
    const handler = button.onclick;
    button.onclick = event => {
      button.onclick = handler;
      window.accessAttempt = handler(event);
    };
    let checks = 0;
    window.fetch = async (...args) => {
      const response = await send(...args);
      if (args[0] === "/v1/trusted-devices/" + action && ++checks === ordinal && response.ok) {
        window.fetch = send;
        await new Promise(resolve => { window.resumeAccessCheck = resolve; });
      }
      return response;
    };
  }, { buttonId, ordinal, action });
  await page.click("#" + buttonId);
  await page.waitForFunction(() => typeof window.resumeAccessCheck === "function");
}

async function releaseAccessCheck(page) {
  await page.evaluate(async () => {
    window.resumeAccessCheck();
    delete window.resumeAccessCheck;
    await window.accessAttempt;
    delete window.accessAttempt;
  });
}

async function loseConnectionDuringUnlock(page, reconnectBeforeReply) {
  await holdAccessCheck(page, "device-unlock", 2);
  await page.context().setOffline(true);
  await page.waitForFunction(() => !navigator.onLine);
  await page.getByText(/Device unlock requires an online check/).waitFor();
  assert.equal(await page.isVisible("#device-unlock"), false);
  if (reconnectBeforeReply) {
    await page.context().setOffline(false);
    await page.waitForSelector("#device-unlock");
  }
  await releaseAccessCheck(page);
  assert.equal(await page.isVisible("#unlocked"), false, "Late access check reopened the vault offline");
  assert.equal(await page.locator("#items > *").count(), 0);
  if (!reconnectBeforeReply) await page.context().setOffline(false);
  await page.waitForSelector("#device-unlock");
  assert.equal(await page.isVisible("#locked"), true);
}

async function requestThisPhone(page, label) {
  await page.click("#add-device");
  await page.fill("#device-label", label);
  await page.click("#device-enroll button");
}

// Pause the real confirmation after local verification, before it can be sent.
async function cancelDuringConfirmation(page, secret) {
  const sent = [];
  const track = request => {
    const path = new URL(request.url()).pathname;
    if (path.startsWith("/v1/trusted-devices/") && !path.endsWith("/list")) sent.push(path);
  };
  page.on("request", track);
  await page.evaluate(() => {
    const form = document.getElementById("device-enroll");
    const enroll = form.onsubmit;
    form.onsubmit = event => {
      form.onsubmit = enroll;
      window.enrollmentAttempt = enroll(event);
    };
    const sign = crypto.subtle.sign;
    crypto.subtle.sign = async (...args) => {
      const result = await sign.apply(crypto.subtle, args);
      if (args[1].algorithm.name === "HMAC") {
        delete crypto.subtle.sign;
        await new Promise(resolve => { window.resumeConfirmation = resolve; });
      }
      return result;
    };
  });
  await requestThisPhone(page, "Cancelled phone");
  await page.waitForFunction(() => typeof window.resumeConfirmation === "function");
  await page.click("#pair-cancel");
  await page.waitForSelector("#locked");
  await page.evaluate(async () => {
    window.resumeConfirmation();
    delete window.resumeConfirmation;
    await window.enrollmentAttempt;
    delete window.enrollmentAttempt;
  });
  page.off("request", track);
  assert.deepEqual(sent, ["/v1/trusted-devices/enroll"]);
  assert.equal(await page.isVisible("#approve-this-device"), false);
  assert.equal(await page.isVisible("#device-unlock"), false);
  assert.equal(await page.locator("#items button, #protected-fields dd").count(), 0);
  await page.fill("#passphrase", secret);
  await page.click("#unlock");
  await page.click("#device-settings summary");
}

async function approveThisPhone(page, secret) {
  const submissions = [];
  const approvals = request => {
    if (request.url().endsWith("/v1/trusted-devices/approve")) submissions.push(request.method());
  };
  page.on("request", approvals);
  // A changed proof response must not enable the local consent form.
  await page.evaluate(() => {
    const send = window.fetch;
    window.fetch = async (...args) => {
      const response = await send(...args);
      if (args[0] !== "/v1/trusted-devices/prove" || !response.ok) return response;
      window.fetch = send;
      const body = await response.json();
      body.pair.ticket = "x".repeat(43);
      return Response.json(body);
    };
  });
  await requestThisPhone(page, "First phone");
  await page.getByText(/device request could not be confirmed/i).waitFor();
  assert.equal(await page.isVisible("#approve-this-device"), false);
  await page.click("#pair-cancel");
  await page.fill("#passphrase", secret);
  await page.click("#unlock");
  await page.click("#device-settings summary");

  await requestThisPhone(page, "First phone");
  await page.getByLabel("Vault passphrase to approve this device", { exact: true }).waitFor();
  assert.equal(await page.getByLabel("Vault passphrase", { exact: true }).count(), 1);
  assert.match(await page.innerText("#this-device-name"), /First phone/);
  assert.doesNotMatch(await page.innerText("#this-device-name"), /device PIN/i);
  assert.match(await page.textContent("#device-help"), /Compatibility mode requires two biometric confirmations/);
  assert.equal(await page.innerText("#pair-code"), "");
  for (const selector of ["#pairing", "#find-pair", "#approve-pair", "#approve-check"]) {
    assert.equal(await page.isVisible(selector), false);
  }
  assert.doesNotMatch(await page.innerText("#device-request"), /pairing code|verify code|compare/i);
  await page.fill("#this-device-passphrase", "incorrect test phrase");
  await page.click("#approve-this-device button");
  await page.locator("#this-device-message").filter({ hasText: /passphrase/i }).waitFor();
  assert.equal(await page.inputValue("#this-device-passphrase"), "");
  assert.deepEqual(submissions, []);
  await page.fill("#this-device-passphrase", secret);
  await page.click("#approve-this-device button");
  await page.getByText("Device approved. Local verification is required each time you unlock.").waitFor();
  assert.deepEqual(submissions, ["POST"]);
  assert.equal(await page.inputValue("#this-device-passphrase"), "");
  assert.equal(await page.isVisible("#approve-this-device"), false);
  page.off("request", approvals);
}

async function reviewPhone(page, secret, code, expectedLabel) {
  assert.match(code, /^[a-zA-Z0-9_-]{12}$/);
  await page.fill("#pair-input", code);
  await page.click("#find-pair button");
  await page.waitForSelector("#approve-name");
  if (expectedLabel) {
    const prompt = await page.innerText("#approve-name");
    assert.ok(prompt.includes(expectedLabel) && prompt.includes(code), "Review must identify the requested device and code");
  }
  if (secret) await page.fill("#approval-secret", secret);
  assert.equal(await page.isVisible("#approve-this-device"), false);
  assert.equal(await page.isVisible("#approve-check"), true);
  assert.equal(await page.locator("#approve-check").evaluate(input => input.required), true);
  await page.check("#approve-check");
}

async function approve(page, secret, code, expectedLabel) {
  await reviewPhone(page, secret, code, expectedLabel);
  await page.click("#approve-pair button");
  await page.getByText("Device approved. Local verification is required each time you unlock.").waitFor();
}

async function sessionStatus(page) {
  return page.evaluate(async () => (await fetch("/v1/session", { cache: "no-store" })).status);
}

// Keep a second copy of the synthetic session in a separate browser context.
// Clearing a cookie or broadcasting sign-out cannot invalidate this copy.
async function verifyDeviceSignOut(phone, origin) {
  const browser = phone.context().browser();
  const storageState = await phone.context().storageState({ indexedDB: true });
  const before = await browser.newContext({ storageState });
  try {
    const observer = await before.newPage();
    observer.setDefaultTimeout(7_500);
    // The second phone has the same browser data and an independent keystore.
    // It must need approval even while the original app session is valid.
    await simulatePhone(observer, () => assert.fail("Unexpected sign-in on the second phone"));
    await observer.goto(origin);
    await observer.waitForSelector("#ask-device");
    assert.equal(await phone.isVisible("#device-unlock"), true);
    assert.equal(await observer.isVisible("#locked"), true);
    assert.equal(await observer.isVisible("#device-unlock"), false);
    assert.equal(await observer.isVisible("#unlocked"), false);
    assert.equal(await observer.inputValue("#passphrase"), "");
    assert.equal(await observer.locator("#items button, #protected-fields dd").count(), 0);
    assert.equal(await sessionStatus(observer), 200);
    const ended = phone.waitForResponse("**/v1/sign-out");
    await phone.click("#account-button");
    await phone.click("#sign-out");
    assert.equal((await ended).status(), 200);
    await phone.waitForSelector("#sign-in-link");
    assert.equal(await phone.textContent("#status"), "Signed out of openPass.");
    assert.equal(await phone.isVisible("#device-unlock"), false);
    assert.equal(await sessionStatus(observer), 401);
  } finally {
    await before.close();
  }
}

async function returnToEnrolledPhone(phone, external, origin, cancelVerification) {
  await verifyDeviceSignOut(phone, origin);
  const requests = [];
  const track = request => {
    const path = new URL(request.url()).pathname;
    if (path.startsWith("/v1/trusted-devices/") && !path.endsWith("/list")) requests.push(path);
  };
  phone.on("request", track);
  try {
    const returning = phone.waitForResponse("**/auth/android/redeem");
    await phone.click("#sign-in-link");
    assert.equal((await returning).status(), 200);
    await phone.waitForSelector("#device-unlock");
    assert.equal(await phone.isVisible("#locked"), true);
    assert.equal(await phone.isVisible("#unlocked"), false);
    assert.equal(await phone.inputValue("#passphrase"), "");
    assert.deepEqual(requests, []);
    await external.goto(origin);
    await external.waitForSelector("#sign-in-link");
    cancelVerification();
    await phone.click("#device-unlock");
    await phone.getByText(/Could not verify this device/).waitFor();
    assert.deepEqual(requests, ["/v1/trusted-devices/unlock"]);
    assert.equal(await phone.isVisible("#unlocked"), false);
    assert.equal(await phone.locator("#items button, #protected-fields dd").count(), 0);
  } finally {
    phone.off("request", track);
  }
}

async function checkSavedLogin(page, password) {
  await page.getByRole("button", { name: "Device fixture", exact: true }).click();
  await page.click("#history-button");
  await page.waitForSelector("#history li");
  assert.deepEqual(await page.locator("#history li span").allTextContents(), ["Version 1 · current"]);
  await page.click("#show");
  await page.locator("#protected-fields dd").first().waitFor();
  assert.ok((await page.locator("#protected-fields dd").allTextContents()).includes(password));
}

// A passphrase-only browser can authorize the first phone without becoming
// a trusted device itself. Keep this profile separate from the Android bridge.
async function approveLockedPhone({ owner, newPage, origin, secret }, options) {
  await owner.fill("#passphrase", secret);
  await owner.click("#unlock");
  await owner.click("#device-settings summary");
  assert.equal(await owner.evaluate(() => typeof window.openPassDevice), "undefined");
  assert.equal(await owner.isVisible("#add-device"), false);
  const { phone, external, cancelVerification } = await signInPhone(newPage, origin, options);
  const checkApproval = () => options?.tap ? options.tap(phone, "#pair-check") : phone.click("#pair-check");
  const label = "Phone approved on the web";
  await phone.click("#ask-device");
  await phone.fill("#device-label", label);
  await phone.click("#device-enroll button");
  await phone.waitForSelector("#pair-code");
  await checkApproval();
  await phone.getByText(/No approval found/).waitFor();
  assert.equal(await phone.isVisible("#device-unlock"), false);
  await approve(owner, secret, await phone.innerText("#pair-code"), label);
  await checkApproval();
  await phone.waitForSelector("#device-unlock");
  assert.equal(await phone.isVisible("#unlocked"), false);
  assert.equal(await phone.inputValue("#passphrase"), "");
  const remove = owner.getByRole("button", { name: "Remove " + label, exact: true });
  return { phone, external, remove, cancelVerification };
}

// Read the server inventory through the owner's independent browser. An idle
// phone must not update its last-unlock time through a verification poll.
async function deviceInventory(owner) {
  const [inventory] = await Promise.all([
    owner.waitForResponse("**/v1/trusted-devices/list"),
    owner.click("#list-devices"),
  ]);
  assert.equal(inventory.status(), 200);
  return (await inventory.json()).devices;
}

async function registeredPhone(owner) {
  const devices = await deviceInventory(owner);
  assert.equal(devices.length, 1);
  assert.equal(devices[0].eligible, true);
  assert.ok(Number.isSafeInteger(devices[0].used));
  return devices[0];
}

async function removeLockedPhone(owner, phone, remove, poll, remaining = []) {
  await remove.click();
  await owner.click("#remove-confirm");
  await owner.getByText(/Device removed/).waitFor();
  await remove.waitFor({ state: "detached" });
  const [revoked] = await Promise.all([
    phone.waitForResponse("**/v1/trusted-devices/" + poll),
    phone.clock.fastForward(15_100),
  ]);
  assert.equal(await sessionStatus(phone), 401, "Removing a verified phone must retire its session");
  assert.equal(revoked.status(), 401);
  await phone.waitForSelector("#sign-in-link");
  assert.equal(await phone.isVisible("#verification"), false);
  assert.equal(await phone.isVisible("#device-unlock"), false);
  assert.equal(await phone.locator("#items button, #protected-fields dd").count(), 0);
  assert.deepEqual(await signInAndListDevices(phone), remaining);
  await phone.getByText("Device not registered", { exact: true }).waitFor();
  assert.equal(await phone.isVisible("#device-unlock"), false);
  assert.equal(await phone.isVisible("#locked"), true);
  assert.equal(await sessionStatus(owner), 200);
  await owner.click("#lock");
}

async function verifyRegisteredPhone(phone) {
  const bar = phone.locator("#verification");
  await bar.getByText("Device registered", { exact: true }).waitFor();
  assert.equal(await bar.getAttribute("data-tone"), "bad");
  assert.equal(await phone.isVisible("#locked"), true);
  await bar.getByRole("button", { name: "Verify device", exact: true }).click();
  await bar.getByText("Device verified", { exact: true }).waitFor();
  await assertVerifiedLock(phone);
}

// Remote removal leaves the local device identifier on the phone. Follow
// the same app through passphrase fallback and a fresh web approval.
async function approveReturningPhone(phone, fixture, previous, survivor, touch) {
  const { owner, secret, password, outage } = fixture;
  const tap = selector => touch ? touch(phone, selector) : phone.tap(selector);
  if (!touch) await phone.setViewportSize({ width: 360, height: 800 });
  await phone.fill("#passphrase", secret);
  await tap("#unlock");
  await checkSavedLogin(phone, password);
  await tap("#lock");
  await phone.getByText("Device not registered", { exact: true }).waitFor();
  assert.equal(await phone.isVisible("#device-unlock"), false);

  const label = "Returning phone";
  await tap("#ask-device");
  await phone.fill("#device-label", label);
  await tap("#device-enroll button");
  await phone.waitForSelector("#pair-code");
  await owner.click("#device-settings summary");
  await approve(owner, secret, await phone.innerText("#pair-code"), label);
  assert.equal(await phone.isVisible("#device-unlock"), false);

  // One tap must pick up the new approval on this document. No reload,
  // automatic unlock or second confirmation should be necessary.
  const originalPage = await phone.evaluateHandle(() => document);
  const [result] = await Promise.all([
    phone.waitForResponse("**/v1/trusted-devices/list"),
    tap("#pair-check"),
  ]);
  assert.equal(result.status(), 200);
  const { devices } = await result.json();
  assert.equal(devices.length, 2);
  assert.deepEqual(devices.find(d => d.id === survivor.id), survivor);
  const replacement = devices.find(d => d.id === previous.id);
  assert.equal(replacement?.label, label);
  assert.ok(replacement.enrolled > previous.enrolled && replacement.eligible);
  assert.equal(replacement.used, null);
  await phone.waitForSelector("#device-unlock");
  assert.ok(await originalPage.evaluate(original => original === document));
  await originalPage.dispose();
  assert.equal(await phone.isVisible("#device-request"), false);
  assert.equal(await phone.textContent("#pair-code"), "");
  assert.equal(await phone.locator("#items button, #protected-fields dd").count(), 0);
  await inPhoneView(phone, "verification-detail");
  await inPhoneView(phone, "verification-action");
  await verifyRegisteredPhone(phone);
  assert.deepEqual(await deviceInventory(owner), devices);

  await tap("#device-unlock");
  await checkSavedLogin(phone, password);
  await outage?.verifyLookup(phone);
  const after = await deviceInventory(owner);
  const used = after.find(d => d.id === replacement.id)?.used;
  assert.ok(Number.isSafeInteger(used) && used >= replacement.enrolled);
  assert.deepEqual(after, devices.map(d => d.id === replacement.id ? { ...d, used } : d));
}

async function webOwnerApprovesPhone(fixture) {
  const { owner, origin, password, secret } = fixture;
  const { phone, external, remove } = await approveLockedPhone(fixture);
  await verifyRegisteredPhone(phone);
  await phone.click("#device-unlock");
  await checkSavedLogin(phone, password);

  await remove.click();
  await owner.click("#remove-cancel");
  // Cancellation must preserve the ability to start a fresh device unlock.
  await phone.click("#lock");
  const verified = phone.waitForResponse("**/v1/trusted-devices/check");
  await phone.click("#device-unlock");
  assert.equal((await verified).status(), 200);
  await checkSavedLogin(phone, password);
  await remove.click();
  // Device check, travel poll, or the unlocked owner's monitoring-policy read
  // may observe the ended session first. Require a real denial and sign-out.
  const [denial] = await Promise.all([
    phone.waitForResponse(response => response.status() === 401 &&
      ([origin + "/v1/trusted-devices/check", origin + "/v1/travel"].includes(response.url()) ||
        /^\/v1\/vault\/[^/]+\/breach-monitoring$/.test(new URL(response.url()).pathname)), { timeout: 30_000 }),
    owner.click("#remove-confirm"),
  ]);
  await owner.getByText(/Device removed/).waitFor();
  await remove.waitFor({ state: "detached" });
  await phone.waitForSelector("#sign-in-link");
  assert.equal(await phone.isVisible("#unlocked"), false);
  assert.equal(await phone.locator("#items button, #protected-fields dd").count(), 0);
  await phone.click("#sign-in-link");
  await phone.waitForSelector("#ask-device");
  assert.equal(await phone.isVisible("#device-unlock"), false);
  assert.equal(await phone.isVisible("#unlocked"), false);
  assert.equal(await owner.isVisible("#unlocked"), true);
  await owner.click("#lock");
  await owner.fill("#passphrase", secret);
  await owner.click("#unlock");
  await checkSavedLogin(owner, password);
  await owner.click("#lock");
  await phone.close();
  await external.close();
  return new URL(denial.url()).pathname;
}

function managedDirectory(tls, origin) {
  const token = randomBytes(32).toString("base64url");
  const transport = trustedLoopbackFetch(tls.cert, [origin]);
  const externalId = randomUUID();
  return {
    member: { organization: { id: "work", role: "member" }, directory: { connector: "staff", externalId } },
    connectors: [{ id: "staff", organization: "work", tenant: "synthetic", groups: [], token }],
    async reconcile(revision, active) {
      const state = { externalId, revision, active, groups: [] };
      const response = await transport(new URL("/v1/directory/staff/user", origin), {
        method: "PUT", headers: { "Content-Type": "application/json", Authorization: "Bearer " + token },
        body: JSON.stringify(state), signal: AbortSignal.timeout(5000),
      });
      assert.equal(response.status, 200);
      assert.deepEqual(await response.json(), state);
    },
  };
}

// Write policy through another signed-in client. The phone sees only the
// real service responses, never the administrator's session or UI.
async function travelController(fixture, admin) {
  const { owner, newPage, issuer, origin, subject } = fixture;
  const controller = admin ? await newPage() : owner;
  if (admin) {
    issuer.setClaims({ sub: admin.subject, exp: Math.floor(Date.now() / 1000) + 900 });
    await controller.goto(origin + "/auth/login");
    await controller.waitForSelector("#locked");
    issuer.setClaims({ exp: Math.floor(Date.now() / 1000) + 900 });
  }
  await controller.click("#travel-settings > summary");
  if (admin) await controller.click("#admin-travel > summary");
  const button = on => controller.getByRole("button", {
    name: "Turn " + (on ? "on" : "off") + (admin ? " managed travel for " + subject : " personal travel"),
    exact: true,
  });
  await button(true).waitFor();
  return async enabled => {
    if (enabled) controller.once("dialog", dialog => dialog.accept());
    await button(enabled).click();
    await button(!enabled).waitFor();
  };
}

async function checkTravelClosed(phone) {
  await phone.waitForSelector("#travel-blocked");
  for (const id of ["current-vault", "unlocked", "locked", "passphrase", "verification", "device-unlock"]) {
    assert.equal(await phone.isVisible("#" + id), false, id + " shown during travel");
  }
  assert.equal(await phone.locator("#items button, #protected-fields dd").count(), 0);
}

async function refreshPhonePolicy(phone) {
  // Use the normal page restoration hook instead of waiting for the 30-second poll.
  const [status] = await Promise.all([
    phone.waitForResponse("**/v1/travel"),
    phone.evaluate(() => window.dispatchEvent(new PageTransitionEvent("pageshow", { persisted: true }))),
  ]);
  assert.equal(status.status(), 200);
}

async function restrictDuringRequest(phone, restrict, step, begin) {
  const path = "**/v1/trusted-devices/" + step;
  const release = Promise.withResolvers();
  await phone.route(path, async route => {
    await release.promise;
    await route.continue();
  }, { times: 1 });
  let request;
  try {
    [request] = await Promise.all([phone.waitForRequest(path), begin()]);
    await restrict(true);
  } finally {
    release.resolve();
  }
  assert.equal((await request.response()).status(), 423);
}

async function cacheTravelLogin(phone, { origin, secret }) {
  const copy = await phone.context().newPage();
  copy.setDefaultTimeout(7_500);
  try {
    await copy.goto(origin + "/offline/");
    await copy.fill("#passphrase", secret);
    await copy.getByRole("button", { name: "Enable offline access" }).click();
    await copy.waitForSelector("#unlocked");
    await copy.waitForFunction(() => Boolean(navigator.serviceWorker.controller));
    const count = await copy.evaluate(async () => {
      const { readOffline } = await import("../assets/offline-cache.mjs");
      return (await readOffline()).rows.length;
    });
    assert.equal(count, 1);
  } finally {
    await copy.close();
  }
}

async function restrictDuringRecheck(phone, restrict, step, { password, outage }) {
  if (step === "check") {
    await phone.click("#device-unlock");
    await checkSavedLogin(phone, password);
    await outage?.verifyLookup(phone);
  }
  await restrict(true);
  // The denial must retire cached data even if the policy refresh fails.
  await phone.route("**/v1/travel", route => route.fulfill({ status: 503, json: {} }), { times: 1 });
  const [denied, refresh] = await Promise.all([
    phone.waitForResponse("**/v1/trusted-devices/" + step),
    phone.waitForResponse("**/v1/travel"),
    step === "check" ? phone.clock.fastForward(15_100)
      : phone.getByRole("button", { name: "Reverify", exact: true }).click(),
  ]);
  assert.equal(denied.status(), 423);
  assert.equal(refresh.status(), 503);
  if (step === "check") {
    await phone.waitForFunction(async () => {
      const { readOffline } = await import("./assets/offline-cache.mjs");
      return await readOffline() === undefined;
    });
  }
}

async function suspendDuringVerification(phone, directory) {
  // Hold the signed finish request until the directory has revoked access.
  await phone.route("**/v1/trusted-devices/finish", async route => {
    try {
      await directory.reconcile(2, false);
    } finally {
      await route.continue();
    }
  }, { times: 1 });
  const [finish] = await Promise.all([
    phone.waitForResponse("**/v1/trusted-devices/finish"),
    phone.click("#device-unlock"),
  ]);
  assert.equal(finish.status(), 401);
  await phone.waitForSelector("#sign-in-link");
  assert.equal(await phone.isVisible("#unlocked"), false);
  assert.equal(await phone.locator("#items button, #protected-fields dd").count(), 0);
}

// Use a disposable on-disk database for binding and restore checks across restarts.
async function startDeviceVault(t, port, options, work, initialServer) {
  const database = work && await mkdtemp(join(tmpdir(), "openpass-device-binding-"));
  let server;
  t.after(async () => {
    try {
      if (server?.listening) await closeHttpsServer(server);
    } finally {
      if (database) await rm(database, { recursive: true, force: true, maxRetries: 3 });
    }
  });
  async function start(subject, restored, factory = createVaultServer) {
    if (server?.listening) await closeHttpsServer(server);
    server = factory(work ? {
      ...options, dbPath: restored ?? join(database, "vault.sqlite"),
      providers: [{ ...work, id: "work", label: "Work", algorithm: "ES256", jwks: options.jwks }],
      accounts: [{ ...options.accounts[0], signIn: {
        allowPrimary: true, bindings: [{ issuer: work.issuer, subject }],
      } }, ...options.accounts.slice(1)],
      oidcFetch: trustedLoopbackFetch(options.tls.cert, [options.oidc.issuer, work.issuer]),
    } : options);
    server.listen(port, "127.0.0.1");
    await once(server, "listening");
  }
  await start("original", undefined, initialServer);
  return { restart: start, database };
}

async function signInAndListDevices(phone, { restored = false } = {}) {
  await phone.reload();
  await phone.waitForSelector("#sign-in-link");
  const inventory = phone.waitForResponse("**/v1/trusted-devices/list");
  await phone.click("#sign-in-link");
  if (restored) {
    await phone.waitForSelector("#travel-blocked");
    assert.equal(await phone.isVisible("#device-unlock"), false);
    assert.equal(await phone.isVisible("#passphrase"), false);
    assert.equal(await phone.locator("#items button, #protected-fields dd").count(), 0);
    await phone.click("#travel-settings > summary");
    await phone.getByRole("button", { name: "Turn off personal travel" }).click();
  }
  const result = await inventory;
  assert.equal(result.status(), 200);
  return (await result.json()).devices;
}

async function returnThroughWork(phone) {
  const devices = await signInAndListDevices(phone);
  assert.equal(devices.length, 1);
  assert.equal(devices[0].label, "Work phone");
  return devices[0].eligible;
}

// Use a separate browser for the owner while the Android bridge stays in
// its Chromium context. The pairing code is the only input from the phone.
async function approvalBrowser(t, engine, chromiumClient, pin) {
  if (engine === "chromium") return chromiumClient;
  assert.ok(["firefox", "msedge"].includes(engine), "Unsupported owner browser");
  const browser = engine === "firefox"
    ? await firefox.launch({ headless: true })
    : await chromium.launch({ channel: "msedge", args: ["--ignore-certificate-errors-spki-list=" + pin] });
  t.after(() => browser.close());
  return browser;
}

const employeeAssurance = "urn:openpass:test:strong";

async function deviceFixture(t, offline, {
  managed = false, configured = false, username, second, family, recoveryScope, additionalAccounts = [], managedTravel, fixtureTls,
  channel = "chromium", ownerBrowser = "chromium", seedPersonal = true, initialServer, organization, companyVaults, clock,
} = {}) {
  const [port, tls, keys] = await Promise.all([reservePort(), fixtureTls ?? createOidcTls(), createIdentityFixture()]);
  const origin = "https://127.0.0.1:" + port;
  const issuer = await startOidcIssuer(tls, origin + "/auth/callback", keys);
  t.after(issuer.close);
  const now = Math.floor(Date.now() / 1000);
  issuer.setClaims({ exp: now + 900, preferred_username: username,
    ...(companyVaults && { acr: employeeAssurance, auth_time: now, iat: now }) });
  const outage = offline ? unreachableWallet("https://example.invalid") : undefined;
  const directory = managed ? managedDirectory(tls, origin) : undefined;
  const work = configured ? await startOidcIssuer(tls, origin + "/auth/callback/work", keys) : undefined;
  if (work) {
    t.after(work.close);
    work.setClaims({ sub: "original", exp: Math.floor(Date.now() / 1000) + 900 });
  }
  const { restart, database } = await startDeviceVault(t, port, {
    origin, tls, dbPath: ":memory:", jwks: keys.operatorJwks, companyVaults, clock,
    oidc: companyVaults ? { ...issuer, requiredAcrValues: [employeeAssurance] } : issuer,
    accounts: [{ subject: keys.ids.operatorSubject, tenant: "synthetic", family, recoveryScope, managedTravel, organization,
      ...directory?.member }, ...(second ? [second] : []), ...additionalAccounts],
    directories: directory?.connectors,
    oidcFetch: trustedLoopbackFetch(tls.cert, [issuer.issuer]),
    trustedAndroidCertificate: Array(32).fill("BA").join(":"),
    walletLookup: outage?.adapter,
  }, work, initialServer);
  await directory?.reconcile(1, true);
  const spki = new X509Certificate(tls.cert).publicKey.export({ format: "der", type: "spki" });
  const pin = createHash("sha256").update(spki).digest("base64");
  const browser = await chromium.launch({ channel, args: ["--ignore-certificate-errors-spki-list=" + pin] });
  t.after(() => browser.close());
  const reviewer = await approvalBrowser(t, ownerBrowser, browser, pin);
  if (reviewer !== browser) t.diagnostic("Owner " + ownerBrowser + " " + reviewer.version() + ", simulated Android Chromium " + browser.version());
  const failures = [];
  async function newPage(options, client = browser) {
    const context = await client.newContext(options);
    const page = await context.newPage();
    page.setDefaultTimeout(7_500);
    page.on("pageerror", error => failures.push(error.name));
    return page;
  }
  async function newOwnerPage() {
    if (ownerBrowser !== "firefox") return newPage({}, reviewer);
    // Firefox lacks Chromium's per-fixture SPKI option. Only the two
    // disposable HTTPS origins may load in this temporary context.
    const page = await newPage({ ignoreHTTPSErrors: true }, reviewer);
    const origins = new Set([origin, new URL(issuer.issuer).origin]);
    await page.context().route("**/*", route => {
      if (origins.has(new URL(route.request().url()).origin)) return route.continue();
      failures.push("Unexpected owner origin");
      return route.abort();
    });
    return page;
  }
  const fixture = { newPage, newOwnerPage, origin, issuer, failures, outage, directory, work, restart, database,
    subject: keys.ids.operatorSubject, fixturePin: pin };
  if (!seedPersonal) return fixture;
  const owner = await newOwnerPage();
  await owner.goto(origin);
  await owner.click("#sign-in-link");
  if (work) await owner.getByRole("link", { name: "Primary sign-in", exact: true }).click();
  await owner.waitForSelector("#locked");
  const { secret, password } = await createPersonalLogin(owner, Boolean(initialServer));
  await owner.reload();
  // The paired Android QA header puts the desktop approver on My vaults too.
  if (await owner.locator(".vault-build[data-sample-vaults]").count()) {
    await owner.waitForSelector("#home-heading");
    await owner.click("#choose-vault");
  }
  await owner.waitForSelector("#locked");
  return { ...fixture, owner, secret, password };
}

async function createPersonalLogin(owner, legacy = false) {
  const secret = randomUUID();
  if (!legacy) await owner.click("#create-personal");
  assert.match(await owner.textContent("#unlock-heading"), /Create your personal vault/);
  await owner.fill("#passphrase", secret);
  await owner.fill("#confirmation", secret);
  await owner.click("#unlock");
  const password = randomUUID();
  await owner.click("#add");
  await owner.fill("#title", "Device fixture");
  await owner.fill("#item-field-username", "qa@example.invalid");
  await owner.fill("#item-field-website", "https://example.invalid/");
  await owner.fill("#item-field-password", password);
  await owner.getByRole("button", { name: "Save item", exact: true }).click();
  await owner.getByRole("button", { name: "Device fixture", exact: true }).waitFor();
  return { secret, password };
}

async function createSharedFixture(owner, group) {
  await owner.click("#account-button");
  await owner.click("#vaults-button");
  await owner.getByRole("link", { name: "Shared vaults", exact: true }).click();
  await owner.click("#creation summary");
  if (group) {
    await owner.click("#generate");
    await owner.selectOption("#shared-target", group);
    await owner.locator("#family-ownership").waitFor();
    assert.equal(await owner.inputValue("#new-code"), "");
    assert.ok(await owner.isDisabled("#create"));
  }
  await owner.click("#generate");
  const code = await owner.inputValue("#new-code");
  assert.equal(code.length, 43);
  await owner.click("#create");
  await owner.getByText("Shared vault created. Enter its unlock code to open it.").waitFor();
  await owner.fill("#unlock-code", code);
  await owner.click("#open");
  const password = randomUUID();
  await owner.click("#new-login");
  await owner.fill("#title", "Shared fixture");
  await owner.fill("#password", password);
  await owner.getByRole("button", { name: "Save shared login", exact: true }).click();
  await owner.getByText("Shared login saved.", { exact: true }).waitFor();
  await owner.click("#lock");
  return { code, password };
}

async function checkSeparateSharedKey(phone, personalSecret, shared) {
  // Hold the first list while the locked view renders, then make the owner retry.
  const pending = Promise.withResolvers();
  await phone.click("#account-button");
  const directory = phone.waitForResponse("**/v1/vault-directory");
  await phone.click("#vaults-button");
  await (await directory).finished();
  await phone.route("**/v1/vault-directory", route => pending.resolve(route), { times: 1 });
  await phone.getByRole("link", { name: "Shared vaults", exact: true }).click();
  await phone.waitForURL("**/shared/", { waitUntil: "commit" });
  const list = await pending.promise;
  try {
    await phone.waitForSelector("#locked");
    assert.equal(await phone.locator("#vault option").count(), 0);
    assert.equal(await phone.isDisabled("#unlock-code"), true, "Wait for the shared vault list before taking a code");
    assert.equal(await phone.isDisabled("#open"), true);
  } finally {
    await list.fulfill({ status: 503, json: {} });
  }
  await phone.getByText("Could not load shared vaults.", { exact: true }).waitFor();
  assert.equal(await phone.isDisabled("#unlock-code"), true);
  assert.equal(await phone.isDisabled("#open"), true);
  await phone.click("#refresh");
  await phone.waitForSelector("#unlock-code:enabled");
  assert.ok(await phone.inputValue("#vault"));
  assert.equal(await phone.isEnabled("#open"), true);
  assert.equal(await phone.inputValue("#unlock-code"), "");
  assert.equal(await phone.locator("#items button, #device-unlock").count(), 0);
  await phone.fill("#unlock-code", personalSecret);
  await phone.click("#open");
  await phone.getByText("Could not unlock the shared vault. Check its unlock code.").waitFor();
  assert.equal(await phone.isVisible("#unlocked"), false);
  assert.equal(await phone.textContent("#revealed"), "");
  await phone.fill("#unlock-code", shared.code);
  await phone.click("#open");
  await phone.getByRole("button", { name: "Shared fixture", exact: true }).click();
  await phone.click("#reveal");
  await phone.waitForSelector("#revealed");
  assert.ok(await phone.innerText("#revealed") === shared.password);
  await phone.click("#personal");
  await phone.waitForSelector("#device-unlock");
  assert.equal(await phone.isVisible("#unlocked"), false);
}

async function checkOfflineRelock(phone, secret, password) {
  await phone.context().setOffline(true);
  await phone.waitForFunction(() => !navigator.onLine);
  await phone.fill("#passphrase", randomUUID());
  await phone.click("#unlock");
  await phone.waitForSelector('#passphrase[aria-invalid="true"]');
  assert.equal(await phone.isVisible("#unlocked"), false);
  assert.equal(await phone.locator("#device-unlock, #items button").count(), 0);
  await phone.fill("#passphrase", secret);
  await phone.click("#unlock");
  await phone.getByRole("button", { name: "Device fixture", exact: true }).click();
  await phone.click("#show-protected");
  await phone.waitForSelector('#password[type="text"]');
  assert.ok(await phone.inputValue("#password") === password);
  await phone.context().setOffline(false);
  await phone.waitForSelector("#offline-unlock");
  assert.equal(await phone.locator("#password, #items button").count(), 0);
}

async function checkSeparateOfflineEnrollment(phone, secret, password, enrollments) {
  await phone.click("#account-button");
  const inventory = phone.waitForResponse("**/v1/offline-devices");
  await phone.getByRole("link", { name: "Offline Mode" }).click();
  await phone.waitForURL("**/offline/");
  const response = await inventory;
  assert.equal(response.status(), 200);
  assert.equal((await response.json()).length, 0);
  const enable = phone.getByRole("button", { name: "Enable offline access", exact: true });
  await enable.waitFor();
  assert.equal(await phone.inputValue("#passphrase"), "");
  assert.equal(await phone.locator("#device-unlock, #items button").count(), 0);
  await phone.fill("#passphrase", randomUUID());
  await enable.click();
  await phone.getByText("Could not unlock the offline vault. Check the passphrase and try again.").waitFor();
  assert.equal(await phone.isVisible("#unlocked"), false);
  assert.equal(enrollments.length, 0);
  const readCache = () => phone.evaluate(async () => (await import("/assets/offline-cache.mjs")).readOffline());
  assert.ok(!await readCache());
  await phone.fill("#passphrase", secret);
  await enable.click();
  await phone.waitForSelector("#unlocked");
  assert.equal(enrollments.length, 1);
  const cached = await readCache();
  assert.deepEqual(Object.keys(cached.device).sort((a, b) => a.localeCompare(b)), ["id", "proof"]);
  assert.deepEqual(Object.keys(cached.vault.key).sort((a, b) => a.localeCompare(b)), ["salt", "wrapped"]);
  const serialized = JSON.stringify(cached);
  for (const marker of [secret, password, "Personal phone", "Device fixture", "Shared fixture"]) {
    assert.ok(!serialized.includes(marker), "Unexpected plaintext in the offline copy");
  }
  assert.match(await phone.innerText("#items"), /Device fixture/);
  assert.doesNotMatch(await phone.innerText("#items"), /Shared fixture/);
  await phone.click("#lock");
  await phone.getByRole("button", { name: "Unlock offline vault", exact: true }).waitFor();
  assert.equal(await phone.locator("#browser-list li").count(), 1);
  await checkOfflineRelock(phone, secret, password);
  await phone.getByRole("link", { name: "Online vault", exact: true }).click();
  await phone.waitForSelector("#device-unlock");
  assert.equal(await phone.isVisible("#unlocked"), false);
}

async function activatePhoneKit(phone, secret) {
  await phone.click("#kit-settings > summary");
  await phone.fill("#kit-passphrase", secret);
  await phone.click("#kit-form button");
  await phone.click("#kit-view");
  const code = await phone.inputValue("#kit-code");
  assert.ok(/^OP1-[A-Za-z0-9_-]{43}$/.test(code));
  await phone.check("#kit-confirm-saved");
  await phone.click("#kit-activate");
  await phone.getByText(/Emergency kit active.*Unlock again to enroll trusted devices/).waitFor();
  assert.equal(await phone.inputValue("#kit-code"), "");
  return code;
}

async function saveRecoveryCode(phone, secret) {
  const code = await activatePhoneKit(phone, secret);
  await phone.waitForSelector("#locked");
  assert.equal(await phone.isVisible("#device-unlock"), false);
  await phone.fill("#passphrase", secret);
  await phone.click("#unlock");
  await phone.click("#kit-settings > summary");
  await phone.getByText("An emergency kit is active.", { exact: true }).waitFor();
  return code;
}

async function assertVerifiedLock(phone, surface = "#locked") {
  await phone.waitForSelector(surface);
  assert.equal(await phone.innerText("#current-state"), "Locked");
  assert.equal(await phone.isVisible("#unlocked"), false);
  assert.equal(await phone.locator("#items button, #protected-fields dd").count(), 0);
  assert.equal(await phone.getAttribute("#verification", "data-tone"), "good");
  assert.equal(await phone.innerText("#verification-state"), "Device verified");
  await phone.locator("#verification-detail").filter({ hasText: "Next server check" }).waitFor({ timeout: 5000 });
  assert.equal(await phone.innerText("#verification-action"), "Reverify");
}

async function approveLocalEnrollment(phone, label, secret) {
  await requestThisPhone(phone, label);
  await phone.fill("#this-device-passphrase", secret);
  await phone.click("#approve-this-device button");
  await phone.getByText("Device approved. Local verification is required each time you unlock.").waitFor();
}

async function enrollAndVerify(phone, label, secret, password, outage) {
  await phone.click("#device-settings > summary");
  await phone.waitForSelector("#add-device");
  assert.equal(await phone.locator("#device-list li").count(), 0);
  await approveLocalEnrollment(phone, label, secret);
  assert.equal(await phone.locator("#device-list li").count(), 1);
  await phone.getByRole("button", { name: "Remove " + label, exact: true }).waitFor();
  await phone.click("#lock");
  await phone.click("#device-unlock");
  await checkSavedLogin(phone, password);
  await outage?.verifyLookup(phone);
  await phone.click("#lock");
  await phone.waitForSelector("#device-unlock");
}

// A new directory epoch or SSO binding needs its own approval. The owner
// can still retire the previous enrollment without signing out the new one.
async function reenrollAfterBindingChange(phone, secret, password, outage) {
  await phone.click("#device-settings > summary");
  const before = await deviceInventory(phone);
  assert.equal(before.length, 1);
  const [previous] = before;
  assert.equal(previous.eligible, false);
  assert.ok(previous.used);
  await approveLocalEnrollment(phone, "Reapproved phone", secret);
  const both = await deviceInventory(phone);
  assert.equal(both.length, 2);
  assert.deepEqual(both.find(device => device.id === previous.id), previous);
  const replacement = both.find(device => device.id !== previous.id);
  assert.equal(replacement?.label, "Reapproved phone");
  assert.equal(replacement.eligible, true);
  assert.equal(replacement.used, null);

  await phone.getByRole("button", { name: "Remove " + previous.label, exact: true }).click();
  const removed = phone.waitForResponse("**/v1/trusted-devices/remove");
  await phone.click("#remove-confirm");
  assert.equal((await removed).status(), 200);
  await phone.getByText(/Device removed/).waitFor();
  assert.equal(await sessionStatus(phone), 200);
  assert.deepEqual(await deviceInventory(phone), [replacement]);

  await phone.click("#lock");
  await verifyRegisteredPhone(phone);
  await phone.click("#device-unlock");
  await checkSavedLogin(phone, password);
  await outage?.verifyLookup(phone);
  await phone.click("#device-settings > summary");
  const used = await registeredPhone(phone);
  assert.equal(used.id, replacement.id);
}

async function recoverOnReplacement(phone, code, oldSecret, invalidCode) {
  await phone.click("#passphrase-help > summary");
  const next = randomUUID();
  let writes = 0;
  const count = request => {
    if (new URL(request.url()).pathname === "/v1/vault/recover") writes++;
  };
  phone.on("request", count);
  async function submit(value) {
    await phone.fill("#recovery-code", value);
    await phone.fill("#recovery-next", next);
    await phone.fill("#recovery-confirmation", next);
    await phone.click("#recovery-form button[type=submit]");
  }
  try {
    await submit(invalidCode ?? "OP1-" + randomBytes(32).toString("base64url"));
    await phone.waitForSelector('#recovery-code[aria-invalid="true"]');
    assert.equal(await phone.inputValue("#recovery-code"), "");
    assert.equal(writes, 0);
    await submit(code);
    await phone.getByText("Vault recovered. Unlock with your new passphrase.", { exact: true }).waitFor();
    assert.equal(writes, 1);
  } finally {
    phone.off("request", count);
  }
  await phone.waitForSelector("#ask-device");
  assert.equal(await phone.isVisible("#device-unlock"), false);
  assert.equal(await phone.isVisible("#unlocked"), false);
  await phone.fill("#passphrase", oldSecret);
  await phone.click("#unlock");
  await phone.waitForSelector('#passphrase[aria-invalid="true"]');
  assert.equal(await phone.locator("#items button, #protected-fields dd").count(), 0);
  return next;
}

// The service has issued the device wrap, but the phone has not consumed it yet.
async function linkSecondPhone(owner, newPage, origin, approvalSecret, options) {
  const { phone: other, external, cancelVerification } = await signInPhone(newPage, origin, options);
  await other.click("#ask-device");
  await other.fill("#device-label", "Second phone");
  await other.click("#device-enroll button");
  await other.waitForSelector("#pair-code");
  await approve(owner, approvalSecret, await other.innerText("#pair-code"), "Second phone");
  await other.click("#pair-check");
  await other.waitForSelector("#device-unlock");
  return { phone: other, external, cancelVerification };
}

async function removeSecondPhone(owner) {
  await owner.getByRole("button", { name: "Remove Second phone", exact: true }).click();
  const removed = owner.waitForResponse("**/v1/trusted-devices/remove");
  await owner.click("#remove-confirm");
  assert.equal((await removed).status(), 200);
  await owner.getByText(/Device removed/).waitFor();
  assert.equal(await owner.locator("#device-list li").count(), 1);
}

async function verifySurvivingPhone(owner, password, outage) {
  assert.equal(await sessionStatus(owner), 200);
  await owner.click("#lock");
  const verified = owner.waitForResponse("**/v1/trusted-devices/check");
  await owner.click("#device-unlock");
  assert.equal((await verified).status(), 200);
  await owner.getByText("Device verified", { exact: true }).waitFor();
  await checkSavedLogin(owner, password);
  await outage?.verifyLookup(owner);
}

async function invalidateAfterFinish(phone, invalidate) {
  await phone.evaluate(() => {
    const send = window.fetch;
    const held = new Promise(resolve => { window.releaseFinish = resolve; });
    window.fetch = async (...args) => {
      const response = await send(...args);
      if (args[0] === "/v1/trusted-devices/finish") {
        window.fetch = send;
        await held;
      }
      return response;
    };
  });
  const finish = phone.waitForResponse("**/v1/trusted-devices/finish");
  await phone.click("#device-unlock");
  assert.equal((await finish).status(), 200);
  await invalidate();
  const check = phone.waitForResponse("**/v1/trusted-devices/check");
  await phone.evaluate(() => {
    window.releaseFinish();
    delete window.releaseFinish;
  });
  assert.equal((await check).status(), 401);
  await phone.waitForSelector("#sign-in-link");
  assert.equal(await phone.isVisible("#unlocked"), false);
  assert.equal(await phone.locator("#items button, #protected-fields dd").count(), 0);
}

async function verifyRetiredPhone(phone) {
  assert.equal(await sessionStatus(phone), 401);
  await phone.reload();
  const redeem = phone.waitForResponse("**/auth/android/redeem");
  await phone.click("#sign-in-link");
  assert.equal((await redeem).status(), 200);
  await phone.waitForSelector("#ask-device");
  assert.equal(await phone.isVisible("#device-unlock"), false);
  assert.equal(await phone.isVisible("#unlocked"), false);
  await phone.click("#passphrase-help > summary");
  await phone.waitForSelector("#no-recovery-kit");
  assert.equal(await phone.isVisible("#recovery-form"), false);
  assert.equal(await phone.locator("#items button, #protected-fields dd").count(), 0);
}

// A rendered element can still be far outside a narrow WebView. Do not
// use Playwright's automatic scrolling to locate the next action.
async function inPhoneView(page, id) {
  const bounds = await page.locator("#" + id).evaluate(async el => {
    await document.fonts.ready;
    await new Promise(resolve => requestAnimationFrame(resolve));
    const rect = el.getBoundingClientRect();
    // Chromium scroll offsets snap to device pixels while layout uses fractional CSS pixels.
    const pixel = value => Math.round(value * devicePixelRatio);
    return {
      top: pixel(rect.top), bottom: pixel(rect.bottom), height: pixel(innerHeight),
      left: pixel(rect.left), right: pixel(rect.right), width: pixel(innerWidth),
      hit: el.contains(document.elementFromPoint(rect.x + rect.width / 2, rect.y + rect.height / 2)),
    };
  });
  assert.ok(bounds.top >= 0 && bounds.bottom <= bounds.height && bounds.left >= 0
    && bounds.right <= bounds.width && bounds.hit,
  id + " should be visible without scrolling " + JSON.stringify(bounds));
}

async function checkPassphrasePair(page, firstId, repeatId, secret) {
  const first = page.locator("#" + firstId);
  const repeat = page.locator("#" + repeatId);
  const hint = page.locator("#" + repeatId + "-hint");
  const prefix = secret.slice(0, 4);
  await first.fill(secret);
  await repeat.fill("!");
  assert.equal(await repeat.getAttribute("aria-invalid"), "true");
  assert.equal(await hint.innerText(), "Passphrases don’t match.");
  assert.equal(await repeat.evaluate(field => getComputedStyle(field).outlineColor), "rgb(180, 35, 24)");
  await repeat.fill(prefix);
  assert.equal(await repeat.getAttribute("aria-invalid"), null);
  assert.equal(await hint.textContent(), "");
  await repeat.pressSequentially("!");
  assert.equal(await repeat.getAttribute("aria-invalid"), "true");
  await repeat.press("Backspace");
  assert.equal(await repeat.getAttribute("aria-invalid"), null);
  await repeat.fill(secret + "!");
  assert.equal(await repeat.getAttribute("aria-invalid"), "true");
  await repeat.fill(secret);
  assert.equal(await repeat.getAttribute("aria-invalid"), null);
  await first.fill("!" + secret);
  assert.equal(await repeat.getAttribute("aria-invalid"), "true");
  await first.fill(secret);
  assert.equal(await hint.textContent(), "");
  assert.equal(await repeat.getAttribute("aria-invalid"), null);
}

test("Android passphrase mismatch feedback and independent visibility at phone width", { timeout: 60_000 }, async t => {
  const second = { subject: "other-owner", tenant: "synthetic" };
  const { newPage, issuer, origin, failures } = await deviceFixture(t, false, { second });
  issuer.setClaims({ sub: second.subject });
  const phone = await newPage({ hasTouch: true, viewport: { width: 320, height: 640 } });
  await signInPhone(newPage, origin, { phonePage: phone, authTab: true });
  const add = phone.getByRole("dialog", { name: "Add vault" });
  await phone.getByRole("heading", { name: "My vaults" }).waitFor();
  assert.equal(await phone.isVisible("#passphrase"), false);
  assert.equal(await phone.isVisible("#current-vault"), false);
  await phone.tap("#home-add");
  await add.getByRole("button", { name: "Create personal vault" }).tap();
  await phone.getByText("Create your personal vault", { exact: true }).waitFor();
  await phone.fill("#passphrase", randomUUID());
  await phone.tap("#cancel-setup");
  assert.equal(await phone.inputValue("#passphrase"), "");
  await phone.tap("#create-personal");
  const secret = randomUUID();
  let writes = 0;
  phone.on("request", request => {
    if (request.method() === "PUT" && request.url() === origin + "/v1/vault") writes++;
  });
  const first = phone.getByLabel("Vault passphrase", { exact: true });
  const repeat = phone.getByLabel("Repeat passphrase", { exact: true });
  const button = name => phone.getByRole("button", { name, exact: true });
  await checkPassphrasePair(phone, "passphrase", "confirmation", secret);
  assert.equal(await phone.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
  assert.equal(await first.getAttribute("type"), "password");
  assert.equal(await repeat.getAttribute("type"), "password");
  await first.evaluate(field => field.setSelectionRange(4, 4));
  await button("Show vault passphrase").tap();
  assert.equal(await first.evaluate(field => field === document.activeElement && field.selectionStart === 4), true);
  assert.equal(await first.getAttribute("type"), "text");
  assert.equal(await repeat.getAttribute("type"), "password");
  await button("Show repeat passphrase").press("Space");
  await button("Hide vault passphrase").tap();
  assert.equal(await first.getAttribute("type"), "password");
  assert.equal(await repeat.getAttribute("type"), "text");
  await phone.evaluate(() => {
    Object.defineProperty(document, "hidden", { configurable: true, value: true });
    document.dispatchEvent(new Event("visibilitychange"));
    delete document.hidden;
    document.dispatchEvent(new Event("visibilitychange"));
  });
  assert.equal(await repeat.getAttribute("type"), "password");
  await first.fill(secret);
  await repeat.fill(secret.slice(0, -1));
  await button("Create vault").tap();
  await phone.locator('#confirmation[aria-invalid="true"]').waitFor();
  assert.equal(writes, 0);
  await repeat.fill(secret);
  await button("Show repeat passphrase").tap();
  await button("Create vault").tap();
  await phone.waitForSelector("#unlocked");
  assert.equal(writes, 1);
  assert.equal(await repeat.getAttribute("type"), "password");
  await phone.click("#vault-key-settings > summary");
  await checkPassphrasePair(phone, "rotation-next", "rotation-confirmation", randomUUID());
  await button("Show new vault passphrase").tap();
  await phone.click("#vault-key-settings > summary");
  await phone.waitForSelector('#rotation-next[type=password]', { state: "attached" });
  await saveRecoveryCode(phone, secret);
  await phone.click("#lock");
  assert.equal(await repeat.isVisible(), false);
  await phone.click("#passphrase-help > summary");
  await checkPassphrasePair(phone, "recovery-next", "recovery-confirmation", randomUUID());
  assert.deepEqual(failures, []);
});

test("Android keeps approval feedback and Verify device in view on a short screen", { timeout: 50_000 }, async t => {
  const { owner, newPage, origin, secret, failures } = await deviceFixture(t, false);
  const { phone } = await signInPhone(newPage, origin, { authTab: true, touch: true });
  await phone.setViewportSize({ width: 320, height: 568 });
  await phone.tap("#ask-device");
  await phone.fill("#device-label", "Short screen");
  await phone.tap("#device-enroll button");
  await phone.waitForSelector("#pair-code");
  const code = await phone.innerText("#pair-code");
  const list = "**/v1/trusted-devices/list";
  await phone.tap("#pair-check");
  await phone.getByText(/No approval found/).waitFor();
  await inPhoneView(phone, "pair-check");
  await inPhoneView(phone, "pair-status");

  const pending = Promise.withResolvers();
  await phone.route(list, route => pending.resolve(route), { times: 1 });
  await phone.tap("#pair-check");
  const delayed = await pending.promise;
  try {
    await inPhoneView(phone, "pair-status");
    assert.equal(await phone.innerText("#pair-status"), "Checking approval…");
    assert.equal(await phone.getAttribute("#pair-check", "aria-busy"), "true");
  } finally {
    await delayed.fulfill({ status: 503, json: {} });
  }
  await phone.getByText(/Could not check approval/).waitFor();
  await inPhoneView(phone, "pair-check");
  await inPhoneView(phone, "pair-status");
  assert.equal(await phone.getAttribute("#pair-check", "aria-busy"), null);
  assert.equal(await phone.isVisible("#device-unlock"), false);
  assert.ok((await phone.innerText("#pair-code")) === code);

  await owner.fill("#passphrase", secret);
  await owner.click("#unlock");
  await owner.click("#device-settings summary");
  await approve(owner, secret, code, "Short screen");
  await phone.tap("#pair-check");
  await phone.getByText("Device registered", { exact: true }).waitFor();
  await inPhoneView(phone, "verification-detail");
  await inPhoneView(phone, "verification-action");
  assert.equal(await phone.evaluate(() => document.activeElement.id), "verification-action");
  assert.equal(await phone.textContent("#pair-status"), "");
  assert.equal(await phone.textContent("#pair-code"), "");
  assert.equal(await phone.innerText("#verification-state"), "Not verified");
  assert.equal(await phone.innerText("#current-state"), "Locked");
  assert.equal(await phone.locator("#items button, #protected-fields dd").count(), 0);
  assert.deepEqual((await deviceInventory(owner)).map(d => d.used), [null]);
  assert.deepEqual(failures, []);
});

async function requestRemoteApproval({ newPage, origin }, label) {
  const { phone } = await signInPhone(newPage, origin, { authTab: true, touch: true });
  await phone.setViewportSize({ width: 320, height: 568 });
  await phone.tap("#ask-device");
  await phone.fill("#device-label", label);
  await phone.tap("#device-enroll button");
  await phone.waitForSelector("#pair-code");
  return phone;
}

async function expectClosedReview(owner) {
  assert.equal(await owner.isVisible("#approve-pair"), false, "The old review must close");
  assert.ok(!await owner.inputValue("#approval-secret"), "Clear the passphrase on the old review");
  assert.equal(await owner.isChecked("#approve-check"), false);
  assert.ok(!await owner.textContent("#approve-name"), "Clear the previous device and code");
}

async function changeDuringReview(owner, oldCode, newCode) {
  // Hold the real inspection response until the next code has been entered.
  await owner.evaluate(() => {
    const form = document.getElementById("find-pair");
    const handler = form.onsubmit;
    form.onsubmit = event => {
      form.onsubmit = handler;
      window.reviewDone = handler(event);
    };
    const send = window.fetch;
    window.fetch = async (...args) => {
      const response = await send(...args);
      if (args[0] === "/v1/trusted-devices/inspect" && response.ok) {
        window.fetch = send;
        await new Promise(resolve => { window.finishReview = resolve; });
      }
      return response;
    };
  });
  await owner.fill("#pair-input", oldCode);
  await owner.click("#find-pair button");
  await owner.waitForFunction(() => typeof window.finishReview === "function");
  await owner.fill("#pair-input", newCode);
  await owner.evaluate(async () => {
    window.finishReview();
    await window.reviewDone;
    delete window.finishReview;
    delete window.reviewDone;
  });
  await expectClosedReview(owner);
}

// Simulate transport failures only after the real service has approved the phone.
async function submitApproval(page, form, outcome) {
  // Start near expiry so the simulated reply stays within the 15 s HTTP timeout.
  if (outcome === "late receipt") await page.clock.fastForward(172_000);
  if (outcome === "refresh failure") {
    await page.route("**/v1/trusted-devices/list", route => route.fulfill({ status: 503, json: {} }), { times: 1 });
  }
  await page.evaluate(({ form, outcome }) => {
    const target = document.querySelector(form);
    const submit = target.onsubmit;
    target.onsubmit = event => {
      target.onsubmit = submit;
      window.approvalDone = submit(event);
    };
    const send = window.fetch;
    window.fetch = async (...args) => {
      const response = await send(...args);
      if (args[0] === "/v1/trusted-devices/approve" && response.ok) {
        window.fetch = send;
        if (outcome === "late receipt" || outcome === "owner lock") {
          await new Promise(resolve => { window.accepted = resolve; });
        }
        if (outcome === "lost receipt") throw new TypeError("Connection lost");
      }
      return response;
    };
  }, { form, outcome });
  const [reply] = await Promise.all([
    page.waitForResponse("**/v1/trusted-devices/approve"),
    page.click(form + " button"),
  ]);
  assert.equal(reply.status(), 200);
  if (outcome === "late receipt" || outcome === "owner lock") {
    await page.waitForFunction(() => typeof window.accepted === "function");
    if (outcome === "owner lock") await page.click("#lock");
    else await page.clock.fastForward(10_000);
    await page.evaluate(() => window.accepted());
  }
  await page.evaluate(async () => {
    await window.approvalDone;
    delete window.approvalDone;
    delete window.accepted;
  });
}

const ownerBrowser = process.env.OPENPASS_TEST_APPROVAL_BROWSER ?? "chromium";
const realReviewTime = process.env.OPENPASS_TEST_APPROVAL_REALTIME === "1";

async function waitForExpiry(owner) {
  if (!realReviewTime) await owner.clock.fastForward(181_000);
  await owner.locator("#review-status").filter({ hasText: "expired" }).waitFor({
    timeout: realReviewTime ? 185_000 : 5_000,
  });
  assert.equal(await owner.locator("#pair-input:focus").count(), 1);
  // Return the approver to service time for a new request.
  if (!realReviewTime) await owner.clock.setSystemTime(new Date());
}

async function openDeviceSettings(owner, secret) {
  await owner.fill("#passphrase", secret);
  await owner.click("#unlock");
  await owner.click("#device-settings summary");
}

async function checkNewEnrollment(phone, { owner, password, outage, failures }) {
  assert.deepEqual((await deviceInventory(owner)).map(d => [d.label, d.used]), [["Next phone", null]]);
  await phone.tap("#pair-check");
  await verifyRegisteredPhone(phone);
  await phone.tap("#device-unlock");
  await checkSavedLogin(phone, password);
  await outage?.verifyLookup(phone);
  assert.deepEqual(failures, []);
}

async function checkApprovalChange(action, fixture, phone) {
  const { owner, secret } = fixture;
  const code = await phone.innerText("#pair-code");
  if (action === "pending lookup") {
    const next = await requestRemoteApproval(fixture, "Next phone");
    await changeDuringReview(owner, code, await next.innerText("#pair-code"));
    return next;
  }
  if (action === "expiry" && !realReviewTime) await owner.clock.install();
  await reviewPhone(owner, secret, code, "First phone");
  if (action === "code edit") {
    const next = await requestRemoteApproval(fixture, "Next phone");
    await owner.fill("#pair-input", await next.innerText("#pair-code"));
    await expectClosedReview(owner);
    return next;
  }
  if (action === "expiry") {
    await waitForExpiry(owner);
  } else {
    const cancelled = phone.waitForResponse("**/v1/trusted-devices/cancel");
    await phone.tap("#pair-cancel");
    assert.equal((await cancelled).status(), 200);
    const denied = owner.waitForResponse("**/v1/trusted-devices/approve");
    await owner.click("#approve-pair button");
    assert.equal((await denied).status(), 403);
    await owner.locator("#review-status").filter({ hasText: "no longer available" }).waitFor();
  }
  await expectClosedReview(owner);
  assert.ok(!await owner.inputValue("#pair-input"));
  return requestRemoteApproval(fixture, "Next phone");
}

for (const offline of [false, true]) {
  const wallet = offline ? "unreachable" : "absent";
  for (const outcome of ["late receipt", "refresh failure", "lost receipt", "owner lock"]) {
    test("Trusted device review with " + outcome + " and openWallet " + wallet, { timeout: 65_000 }, async t => {
      const fixture = await deviceFixture(t, offline, { ownerBrowser });
      const { owner, secret } = fixture;
      if (outcome === "late receipt") await owner.clock.install();
      await openDeviceSettings(owner, secret);
      const phone = await requestRemoteApproval(fixture, "Next phone");
      await reviewPhone(owner, secret, await phone.innerText("#pair-code"), "Next phone");
      const submissions = [];
      owner.on("request", req => {
        if (req.url().endsWith("/trusted-devices/approve")) submissions.push(req.method());
      });
      await submitApproval(owner, "#approve-pair", outcome);
      const message = await owner.innerText("#status");
      assert.equal(await owner.innerText("#review-status"), "");
      if (outcome === "owner lock") {
        assert.equal(await owner.isVisible("#locked"), true);
        assert.doesNotMatch(message, /approved|confirm approval/i);
      } else if (outcome === "lost receipt") {
        assert.match(message, /Could not confirm.*Refresh devices/);
      } else {
        assert.match(message, /^Device approved\./);
      }
      if (outcome === "refresh failure" || outcome === "lost receipt") {
        assert.match(message, /Refresh devices/);
        await owner.click("#list-devices");
        await owner.getByRole("button", { name: "Remove Next phone", exact: true }).waitFor();
      }
      await expectClosedReview(owner);
      assert.equal(await owner.inputValue("#pair-input"), "");
      assert.equal(await phone.isVisible("#device-unlock"), false);
      if (outcome === "owner lock") await openDeviceSettings(owner, secret);
      await checkNewEnrollment(phone, fixture);
      assert.deepEqual(submissions, ["POST"]);
    });
  }

  test("Android receives late approval on the same phone with openWallet " + wallet, { timeout: 65_000 }, async t => {
    const fixture = await deviceFixture(t, offline);
    const { phone } = await signInPhone(fixture.newPage, fixture.origin);
    await phone.clock.install();
    await openDeviceSettings(phone, fixture.secret);
    await requestThisPhone(phone, "Local phone");
    await phone.fill("#this-device-passphrase", fixture.secret);
    await submitApproval(phone, "#approve-this-device", "late receipt");
    assert.match(await phone.innerText("#status"), /^Device approved\./);
    assert.equal(await phone.isVisible("#approve-this-device"), false);
    assert.equal(await phone.locator("#device-list li").count(), 1);
    await phone.click("#lock");
    await verifyRegisteredPhone(phone);
    await phone.click("#device-unlock");
    await checkSavedLogin(phone, fixture.password);
    await fixture.outage?.verifyLookup(phone);
    assert.deepEqual(fixture.failures, []);
  });

  test("Trusted device review after locking the owner vault with openWallet " + wallet, { timeout: 65_000 }, async t => {
    const fixture = await deviceFixture(t, offline, { ownerBrowser });
    const { owner, secret, password } = fixture;
    await openDeviceSettings(owner, secret);
    const phone = await requestRemoteApproval(fixture, "Next phone");
    const code = await phone.innerText("#pair-code");
    let submissions = 0;
    owner.on("request", request => {
      if (request.url().endsWith("/trusted-devices/approve")) submissions++;
    });
    await reviewPhone(owner, secret, code, "Next phone");
    await owner.getByRole("button", { name: "Lock vault", exact: true }).press("Enter");
    await owner.waitForSelector("#locked");
    await expectClosedReview(owner);
    assert.ok(!await owner.inputValue("#pair-input"));
    assert.equal(await owner.isVisible("#device-unlock"), false);
    await phone.tap("#pair-check");
    await phone.getByText(/No approval found/).waitFor();
    assert.equal(await phone.isVisible("#device-unlock"), false);

    await openDeviceSettings(owner, secret);
    await expectClosedReview(owner);
    assert.deepEqual(await deviceInventory(owner), []);
    assert.equal(submissions, 0);
    await approve(owner, secret, code, "Next phone");
    assert.equal(submissions, 1);
    await checkNewEnrollment(phone, fixture);
    await checkSavedLogin(owner, password);
  });

  test("Trusted device review in two owner windows with openWallet " + wallet, { timeout: 65_000 }, async t => {
    const fixture = await deviceFixture(t, offline, { ownerBrowser });
    const { owner, newOwnerPage, origin, secret } = fixture;
    const other = await newOwnerPage();
    await other.goto(origin);
    await other.click("#sign-in-link");
    const phone = await requestRemoteApproval(fixture, "Next phone");
    const code = await phone.innerText("#pair-code");
    const reviewers = [owner, other];
    for (const page of reviewers) {
      await openDeviceSettings(page, secret);
      await reviewPhone(page, secret, code, "Next phone");
    }
    const results = await Promise.all(reviewers.map(async page => {
      const decision = page.waitForResponse("**/v1/trusted-devices/approve");
      await page.click("#approve-pair button");
      return (await decision).status();
    }));
    assert.deepEqual(results.toSorted((a, b) => a - b), [200, 403]);
    const winner = reviewers[results.indexOf(200)];
    const refused = reviewers[results.indexOf(403)];
    await winner.getByText("Device approved. Local verification is required each time you unlock.").waitFor();
    await refused.locator("#review-status").filter({ hasText: "no longer available" }).waitFor();
    for (const page of reviewers) await expectClosedReview(page);
    await checkNewEnrollment(phone, fixture);
  });

  for (const action of ["code edit", "pending lookup", "expiry", "phone cancellation"]) {
    test("Trusted device review after " + action + " with openWallet " + wallet,
      { timeout: realReviewTime && action === "expiry" ? 245_000 : 65_000 }, async t => {
        const fixture = await deviceFixture(t, offline, { ownerBrowser });
        const { owner, secret } = fixture;
        await openDeviceSettings(owner, secret);
        const decisions = [];
        owner.on("response", response => {
          if (response.url().endsWith("/trusted-devices/approve")) decisions.push(response.status());
        });
        const first = await requestRemoteApproval(fixture, "First phone");
        const next = await checkApprovalChange(action, fixture, first);
        const refused = action === "phone cancellation" ? [403] : [];
        assert.deepEqual(decisions, refused);
        assert.deepEqual(await deviceInventory(owner), []);
        await approve(owner, secret, await next.innerText("#pair-code"), "Next phone");
        assert.deepEqual(decisions, [...refused, 200]);
        if (action !== "phone cancellation") await first.tap("#pair-check");
        assert.equal(await first.isVisible("#device-unlock"), false);
        assert.equal(await first.innerText("#current-state"), "Locked");
        await checkNewEnrollment(next, fixture);
      });
  }
}

test("Android checks a delayed approval before asking for a replacement request", { timeout: 55_000 }, async t => {
  const { owner, origin, newPage, password, secret, failures } = await deviceFixture(t, false);
  const waiting = await requestRemoteApproval({ newPage, origin }, "Waiting phone");
  const approved = await requestRemoteApproval({ newPage, origin }, "Approved phone");
  await owner.fill("#passphrase", secret);
  await owner.click("#unlock");
  await owner.click("#device-settings summary");
  await approve(owner, secret, await approved.innerText("#pair-code"), "Approved phone");

  // Only the clients advance past the three-minute request window. The
  // service has already enrolled the approved phone, which must stay usable.
  for (const page of [waiting, approved]) {
    await page.clock.install();
    await page.clock.fastForward(181_000);
  }
  await waiting.bringToFront();
  await waiting.tap("#pair-check");
  await waiting.getByText(/This request expired/).waitFor();
  await inPhoneView(waiting, "pair-status");
  assert.equal(await waiting.isVisible("#device-unlock"), false);
  await waiting.tap("#pair-cancel");
  await waiting.waitForSelector("#ask-device");
  assert.equal(await waiting.textContent("#pair-status"), "");
  assert.equal(await waiting.textContent("#pair-code"), "");

  await approved.bringToFront();
  await approved.tap("#pair-check");
  await approved.getByText("Device registered", { exact: true }).waitFor();
  await inPhoneView(approved, "verification-action");
  assert.equal(await approved.innerText("#current-state"), "Locked");
  assert.deepEqual((await deviceInventory(owner)).map(d => [d.label, d.used]), [["Approved phone", null]]);
  await approved.tap("#device-unlock");
  await checkSavedLogin(approved, password);
  assert.deepEqual(failures, []);
});

test("Android explains browser sign-in failures and waits for an explicit retry", { timeout: 30_000 }, async t => {
  const { newPage, errors } = await renewableVault(t, {
    trustedAndroidCertificate: new Array(32).fill("BA").join(":"),
  });
  const phone = await newPage();
  const exchanges = [];
  phone.on("request", request => {
    if (new URL(request.url()).pathname === "/auth/android/redeem") exchanges.push(request.method());
  });
  await phone.addInitScript(() => {
    window.loginStarts = 0;
    window.openPassDevice = {
      postMessage(input) {
        const { request, action } = JSON.parse(input);
        if (action !== "login") throw new Error("Unexpected device operation");
        window.loginStarts++;
        const unavailable = window.loginFailure;
        if (unavailable === "silent") return;
        this.onmessage({ data: JSON.stringify({ request, unavailable }) });
      },
    };
  });
  await phone.clock.install();
  await phone.goto(qaOrigin);
  const link = phone.locator("#sign-in-link");
  let attempts = 0;
  for (const [reason, notice] of [
    ["cancelled", "Sign-in cancelled. Tap Sign in to try again."],
    ["link", "The browser could not verify the openPass link. If this continues, contact support."],
    ["link-timeout", "The browser timed out verifying the openPass link. Check your connection and try again."],
    ["response", "openPass could not confirm the sign-in response. Start sign-in again from this app."],
    ["browser", "Could not open a browser. Check that a browser is enabled and try again."],
    ["expired", "Sign-in expired. Tap Sign in to start again."],
    ["silent", "Sign-in expired. Tap Sign in to start again."],
  ]) {
    await phone.evaluate(value => { window.loginFailure = value; }, reason);
    await link.press("Enter");
    if (reason === "silent") {
      assert.equal(await link.getAttribute("aria-disabled"), "true");
      await phone.clock.fastForward(300_001);
    }
    await phone.waitForFunction(() => document.getElementById("status").textContent.length > 0);
    assert.equal(await phone.innerText("#status"), notice);
    assert.equal(await link.getAttribute("aria-disabled"), null);
    assert.equal(await link.innerText(), "Sign in");
    assert.equal(await phone.evaluate(() => window.loginStarts), ++attempts);
    assert.equal(await phone.isVisible("#locked"), false);
    assert.equal(await phone.isVisible("#unlocked"), false);
    assert.deepEqual(exchanges, []);
  }
  assert.deepEqual(errors, []);
});

test("Android keeps one sign-in pending until the app finishes the provider return", { timeout: 30_000 }, async t => {
  const { newPage, errors } = await renewableVault(t, {
    trustedAndroidCertificate: new Array(32).fill("BA").join(":"),
  });
  const phone = await newPage();
  // Only a synthetic return. Stop before sending it to the local service.
  await phone.addInitScript(() => {
    window.loginStarts = 0;
    window.openPassDevice = {
      postMessage(input) {
        const { action, request } = JSON.parse(input);
        if (action !== "login") throw new Error("Unexpected device operation");
        window.loginStarts++;
        const value = window.loginStarts <= 2 ? { code: "fixture", verifier: "fixture" } : null;
        this.onmessage({ data: JSON.stringify({ request, value }) });
      },
    };
  });
  const pending = Promise.withResolvers();
  await phone.route("**/auth/android/redeem", pending.resolve, { times: 1 });
  await phone.goto(qaOrigin);
  const link = phone.locator("#sign-in-link");
  await link.click();
  const exchange = await pending.promise;
  // Even programmatic activation must respect the busy state.
  await link.evaluate(element => element.click());
  assert.equal(await phone.evaluate(() => window.loginStarts), 1);
  assert.equal(await link.getAttribute("aria-disabled"), "true");
  assert.equal(await link.innerText(), "Signing in…");
  assert.equal(await phone.innerText("#status"), "Finishing sign-in…");
  assert.equal(await phone.isVisible("#unlocked"), false);
  await exchange.fulfill({ status: 503, json: {} });
  await phone.getByText("Could not finish sign-in. Check your connection and try again.", { exact: true }).waitFor();
  assert.equal(await link.getAttribute("aria-disabled"), null);
  assert.equal(await link.innerText(), "Sign in");
  assert.equal(await phone.evaluate(() => window.loginStarts), 1);
  await phone.route("**/auth/android/redeem", route => route.fulfill({ status: 401, json: {} }), { times: 1 });
  await link.press("Enter");
  await phone.getByText("Sign-in is no longer valid. Start sign-in again from this app.", { exact: true }).waitFor();
  assert.equal(await phone.evaluate(() => window.loginStarts), 2);
  assert.equal(await link.getAttribute("aria-disabled"), null);
  await link.press("Enter");
  await phone.getByText(/Sign-in expired or was cancelled/).waitFor();
  assert.equal(await phone.evaluate(() => window.loginStarts), 3);
  assert.equal(await link.getAttribute("aria-disabled"), null);
  assert.equal(await phone.isVisible("#locked"), false);
  assert.equal(await phone.isVisible("#unlocked"), false);
  assert.deepEqual(errors, []);
});

test("Trusted device refresh feedback and per-device actions at phone width", { timeout: 60_000 }, async t => {
  const { owner, secret, failures } = await deviceFixture(t, false);
  await owner.setViewportSize({ width: 360, height: 800 });
  const enrolled = Date.UTC(2026, 1, 15, 10);
  const phone = { id: randomUUID(), label: "QA phone", enrolled, used: enrolled + 3600000 };
  const tablet = { id: randomUUID(), label: "QA tablet", enrolled, used: null };
  const refresh = owner.locator("#list-devices");
  const notice = owner.locator("#device-refresh-status");
  const timestamp = owner.locator("#device-refresh-time");
  const cards = owner.locator("#device-list > li");
  const listPath = "**/v1/trusted-devices/list";
  const reply = (route, devices) => route.fulfill({ json: { scope: "inventory-test", devices } });
  await owner.fill("#passphrase", secret);
  await owner.click("#unlock");
  await owner.click("#device-settings > summary");
  await owner.getByText("No trusted devices", { exact: true }).waitFor();

  const first = await timestamp.getAttribute("datetime");
  assert.ok(first);
  const waiting = new Promise(resolve => owner.route(listPath, resolve, { times: 1 }));
  await refresh.click();
  const held = await waiting;
  assert.equal(await refresh.isDisabled(), true);
  assert.equal(await refresh.getAttribute("aria-busy"), "true");
  assert.equal(await refresh.textContent(), "Refreshing…");
  assert.equal(await timestamp.getAttribute("datetime"), first);
  await reply(held, [phone]);
  await owner.getByText("Devices refreshed. 1 trusted device.", { exact: true }).waitFor();
  assert.equal(await refresh.isEnabled(), true);
  assert.notEqual(await timestamp.getAttribute("datetime"), first);
  assert.equal(await cards.count(), 1);
  const lastUsed = await cards.locator("dd").last().textContent();

  await owner.route(listPath, route => reply(route, [phone, tablet]), { times: 1 });
  await refresh.click();
  await owner.getByText("Devices refreshed. 2 trusted devices.", { exact: true }).waitFor();
  assert.equal(await cards.count(), 2);
  assert.equal(await cards.first().locator("dd").last().textContent(), lastUsed);
  assert.equal(await cards.last().locator("dd").last().textContent(), "Never used");
  const one = await cards.first().boundingBox();
  const two = await cards.last().boundingBox();
  assert.ok(two.y > one.y + one.height);
  assert.equal(await owner.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
  const remove = cards.last().getByRole("button", { name: "Remove QA tablet", exact: true });
  await remove.click();
  assert.equal(await cards.first().locator("#confirm-removal").count(), 0);
  assert.match(await cards.last().locator("#removal-label").textContent(), /QA tablet/);
  await owner.click("#remove-cancel");
  assert.equal(await remove.evaluate(button => button === document.activeElement), true);
  assert.equal(await cards.count(), 2);

  const lastGood = await timestamp.getAttribute("datetime");
  await owner.route(listPath, route => route.fulfill({ status: 503, json: {} }), { times: 1 });
  await refresh.click();
  await notice.filter({ hasText: "Could not refresh devices" }).waitFor();
  assert.equal(await refresh.isEnabled(), true);
  assert.equal(await timestamp.getAttribute("datetime"), lastGood);
  assert.equal(await cards.count(), 2);
  await refresh.click();
  await owner.getByText("Devices refreshed. 0 trusted devices.", { exact: true }).waitFor();
  assert.equal(await cards.count(), 0);
  await owner.click("#lock");
  await owner.waitForSelector("#locked");
  assert.equal(await timestamp.getAttribute("datetime"), null);
  assert.equal(await notice.textContent(), "");
  assert.deepEqual(failures, []);
});

for (const offline of [false, true]) {
  test("trusted devices in Chromium with simulated hardware and openWallet " + (offline ? "unreachable" : "absent"),
    { timeout: 75_000 }, async t => {
      const { owner, newPage, origin, secret, password, failures, outage } = await deviceFixture(t, offline);
      assert.equal(await owner.isVisible("#device-unlock"), false);
      assert.match(await owner.textContent("#unlock-help"), /already has an encrypted vault/);
      assert.match(await owner.textContent("#vault-account"), /synthetic/);
      await owner.route("**/v1/vault", route => route.fulfill({ status: 503, json: {} }), { times: 1 });
      await owner.reload();
      await owner.waitForSelector("#retry-lookup");
      assert.equal(await owner.isVisible("#unlock"), false);
      await owner.click("#retry-lookup");
      await owner.waitForSelector("#locked");
      await passphraseOnlyPhone(newPage, origin, secret);
      const deniedAt = await webOwnerApprovesPhone({ owner, newPage, origin, secret, password });
      t.diagnostic("Web approval, cancelled removal, HTTP 401 at " + deniedAt +
        ", sign-in without trust and original passphrase access preserved revision 1");
      const cancel = await simulatePhone(owner);
      await owner.fill("#passphrase", secret);
      await owner.click("#unlock");
      await owner.click("#device-settings summary");
      await cancelDuringConfirmation(owner, secret);
      await approveThisPhone(owner, secret);
      await owner.click("#lock");
      cancel();
      await owner.click("#device-unlock");
      await owner.getByText(/Could not verify this device/).waitFor();
      assert.equal(await owner.isVisible("#unlocked"), false);
      await owner.click("#device-unlock");
      await owner.waitForSelector("#add");
      await owner.click("#device-settings summary");
      const { phone: other, external, cancelVerification } = await linkSecondPhone(owner, newPage, origin);
      await returnToEnrolledPhone(other, external, origin, cancelVerification);
      t.diagnostic("Sign-out retired the prior session. Fresh SSO stayed locked and cancellation sent no finish.");
      await loseConnectionDuringUnlock(other, false);
      await loseConnectionDuringUnlock(other, true);
      await other.click("#device-unlock");
      await checkSavedLogin(other, password);
      await outage?.verifyLookup(other);
      assert.equal(await other.inputValue("#passphrase"), "");
      await other.evaluate(() => {
        Object.defineProperty(document, "hidden", { configurable: true, value: true });
        document.dispatchEvent(new Event("visibilitychange"));
        delete document.hidden;
        document.dispatchEvent(new Event("visibilitychange"));
      });
      await other.waitForSelector("#locked");
      await other.click("#device-unlock");
      await other.waitForSelector("#add");
      await other.evaluate(() => {
        const now = Date.now;
        Date.now = () => now() + 301_000;
        window.dispatchEvent(new Event("focus"));
        Date.now = now;
      });
      await other.waitForSelector("#locked");
      await other.click("#device-unlock");
      await other.waitForSelector("#add");
      await other.context().setOffline(true);
      await other.waitForSelector("#locked");
      assert.equal(await other.locator("#protected-fields dd").count(), 0);
      await other.context().setOffline(false);
      await other.waitForSelector("#device-unlock");
      await invalidateAfterFinish(other, () => removeSecondPhone(owner));
      await verifyRetiredPhone(other);
      await verifySurvivingPhone(owner, password, outage);
      await external.close();
      t.diagnostic("A late finish response could not restore trust. The remaining phone unlocked revision 1 again.");
      await owner.click("#account-button");
      await owner.click("#sign-out");
      await owner.waitForSelector("#sign-in-link");
      assert.deepEqual(failures, []);
    });

  test("Android removal while verified but still locked with openWallet " + (offline ? "unreachable" : "absent"),
    { timeout: 50_000 }, async t => {
      const fixture = await deviceFixture(t, offline);
      const { owner, origin, password, secret, failures } = fixture;
      const { phone, remove } = await approveLockedPhone(fixture);
      // Return through SSO so this session has neither enrolled nor unlocked the phone.
      await verifyDeviceSignOut(phone, origin);
      const registrations = await signInAndListDevices(phone);
      assert.equal(registrations.length, 1);
      assert.equal(registrations[0].used, null);
      const operations = [];
      phone.on("request", request => {
        const path = new URL(request.url()).pathname;
        if (path.startsWith("/v1/trusted-devices/")) operations.push(path.split("/").pop());
      });
      await phone.clock.install();
      await verifyRegisteredPhone(phone);
      await removeLockedPhone(owner, phone, remove, "observe");
      assert.deepEqual(operations, ["verify", "confirm", "observe", "observe", "list"]);
      await owner.fill("#passphrase", secret);
      await owner.click("#unlock");
      await checkSavedLogin(owner, password);
      assert.deepEqual(failures, []);
    });

  test("Android removal after fresh sign-in preserves the second phone with openWallet " +
    (offline ? "unreachable" : "absent"), { timeout: 60_000 }, async t => {
      const fixture = await deviceFixture(t, offline);
      const { owner, newPage, origin, password, secret, failures, outage } = fixture;
      const { phone, remove } = await approveLockedPhone(fixture, { authTab: true, touch: true });
      const { phone: other } = await linkSecondPhone(owner, newPage, origin, secret);

      // A prior unlock must not carry over to the new Auth Tab session.
      await phone.click("#device-unlock");
      await checkSavedLogin(phone, password);
      await phone.click("#lock");
      await assertVerifiedLock(phone);
      await verifyDeviceSignOut(phone, origin);
      const devices = await signInAndListDevices(phone);
      assert.equal(devices.length, 2);
      const survivor = devices.find(device => device.label === "Second phone");
      assert.ok(survivor?.eligible);
      await phone.clock.install();
      await verifyRegisteredPhone(phone);
      await removeLockedPhone(owner, phone, remove, "observe", [survivor]);
      assert.equal(await phone.isVisible("#passphrase"), true);

      await owner.fill("#passphrase", secret);
      await owner.click("#unlock");
      await checkSavedLogin(owner, password);
      const previous = devices.find(d => d.id !== survivor.id);
      assert.ok(previous.used);
      await approveReturningPhone(phone, fixture, previous, survivor);

      assert.equal(await sessionStatus(other), 200);
      await other.click("#device-unlock");
      await checkSavedLogin(other, password);
      await outage?.verifyLookup(other);
      assert.deepEqual(failures, []);
    });

  test("Android Auth Tab return, idle verification and fresh unlock with openWallet " +
    (offline ? "unreachable" : "absent"), { timeout: 60_000 }, async t => {
      const fixture = await deviceFixture(t, offline);
      const { owner, password, failures, outage } = fixture;
      const { phone, remove, cancelVerification } = await approveLockedPhone(fixture, { authTab: true });
      await phone.clock.install();
      await verifyRegisteredPhone(phone);
      await phone.click("#unlock-current");
      await checkSavedLogin(phone, password);
      await outage?.verifyLookup(phone);
      const before = await registeredPhone(owner);
      const actions = [];
      phone.on("request", request => {
        const path = new URL(request.url()).pathname;
        if (path.startsWith("/v1/trusted-devices/")) actions.push(path.split("/").pop());
      });

      await phone.clock.fastForward(301_000);
      await phone.getByText("Vault locked after inactivity.", { exact: true }).waitFor();
      await assertVerifiedLock(phone);
      const [poll] = await Promise.all([
        phone.waitForResponse("**/v1/trusted-devices/check"),
        phone.clock.fastForward(15_100),
      ]);
      assert.equal(poll.status(), 200);
      await assertVerifiedLock(phone);
      assert.ok(actions.length >= 2 && actions.every(action => action === "check"));
      assert.deepEqual(await registeredPhone(owner), before);

      cancelVerification();
      await phone.click("#unlock-current");
      await phone.getByText("Verification incomplete", { exact: true }).waitFor();
      // The idle lock retains the previous check. Cancelling a new local
      // authentication leaves verification incomplete and releases no key.
      assert.equal(await phone.isVisible("#locked"), true);
      assert.equal(await phone.isVisible("#unlocked"), false);
      assert.equal(await phone.getAttribute("#verification", "data-tone"), "bad");
      assert.equal(await phone.locator("#items button, #protected-fields dd").count(), 0);
      assert.equal(actions.includes("finish"), false);
      assert.deepEqual(await registeredPhone(owner), before);
      await phone.click("#unlock-current");
      await checkSavedLogin(phone, password);
      await outage?.verifyLookup(phone);
      assert.deepEqual(actions.filter(action => ["unlock", "finish"].includes(action)), ["unlock", "unlock", "finish"]);
      const after = await registeredPhone(owner);
      assert.deepEqual(after, { ...before, used: after.used });
      assert.ok(after.used > before.used);

      await phone.click("#lock");
      await assertVerifiedLock(phone);
      await removeLockedPhone(owner, phone, remove, "check");
      assert.deepEqual(failures, []);
    });

  test("Android removal after relocking Personal without a recovery kit and openWallet " +
    (offline ? "unreachable" : "absent"), { timeout: 50_000 }, async t => {
      const fixture = await deviceFixture(t, offline);
      const { owner, password, secret, failures, outage } = fixture;
      const { phone, remove } = await approveLockedPhone(fixture);
      await phone.clock.install();
      await phone.click("#device-unlock");
      await checkSavedLogin(phone, password);
      await outage?.verifyLookup(phone);
      await phone.click("#lock");
      await assertVerifiedLock(phone);
      await removeLockedPhone(owner, phone, remove, "check");

      // SSO restored the account session. Neither phone approval nor a kit remains.
      await phone.click("#passphrase-help > summary");
      await phone.waitForSelector("#no-recovery-kit");
      assert.equal(await phone.isVisible("#recovery-form"), false);
      await phone.fill("#passphrase", randomUUID());
      await phone.click("#unlock");
      await phone.waitForSelector('#passphrase[aria-invalid="true"]');
      assert.equal(await phone.inputValue("#passphrase"), "");
      assert.equal(await phone.isVisible("#locked"), true);
      assert.equal(await phone.isVisible("#confirmation"), false);
      assert.equal(await phone.locator("#items button, #protected-fields dd").count(), 0);
      outage?.assertNoFurtherRequests();

      await phone.fill("#passphrase", secret);
      await phone.click("#unlock");
      await checkSavedLogin(phone, password);
      await outage?.verifyLookup(phone);
      await phone.click("#lock");
      await phone.getByText("Device not registered", { exact: true }).waitFor();
      assert.equal(await phone.isVisible("#device-unlock"), false);
      assert.equal(await phone.getAttribute("#verification", "data-tone"), "bad");
      assert.deepEqual(failures, []);
    });

  test("Android removal before proof submission with openWallet " + (offline ? "unreachable" : "absent"),
    { timeout: 60_000 }, async t => {
      const { owner, newPage, origin, secret, password, failures, outage } = await deviceFixture(t, offline);
      await simulatePhone(owner);
      await owner.fill("#passphrase", secret);
      await owner.click("#unlock");
      await enrollAndVerify(owner, "First phone", secret, password, outage);
      await owner.click("#device-unlock");
      await owner.click("#device-settings summary");
      const { phone, external, cancelVerification } = await linkSecondPhone(owner, newPage, origin);
      // Fresh sign-in has a valid account session but no completed device unlock.
      await returnToEnrolledPhone(phone, external, origin, cancelVerification);
      const finishPath = "**/v1/trusted-devices/finish";
      const release = Promise.withResolvers();
      const submitted = phone.waitForRequest(finishPath);
      await phone.route(finishPath, async route => {
        await release.promise;
        await route.continue();
      }, { times: 1 });
      await phone.click("#device-unlock");
      const pending = await submitted;
      try {
        assert.equal(await phone.isVisible("#locked"), true);
        await removeSecondPhone(owner);
      } finally {
        release.resolve();
      }
      assert.equal((await pending.response()).status(), 403);
      await phone.getByText("Device access unavailable", { exact: true }).waitFor();
      assert.equal(await phone.isVisible("#unlocked"), false);
      assert.equal(await phone.locator("#items button, #protected-fields dd").count(), 0);
      assert.equal(await phone.isVisible("#device-unlock"), false, "Retired device must not offer another stale unlock");
      await phone.getByRole("button", { name: "Verify device", exact: true }).click();
      await phone.waitForSelector("#ask-device");
      await phone.getByText("Device not registered", { exact: true }).waitFor();
      assert.equal(await phone.isVisible("#device-unlock"), false);
      assert.equal(await phone.isVisible("#locked"), true);
      await phone.click("#account-button");
      await phone.click("#sign-out");
      await phone.waitForSelector("#sign-in-link");
      const devices = await signInAndListDevices(phone);
      assert.deepEqual(devices.map(device => device.label), ["First phone"]);
      await phone.waitForSelector("#ask-device");
      assert.equal(await phone.isVisible("#device-unlock"), false);
      assert.equal(await phone.isVisible("#unlocked"), false);
      assert.equal(await phone.locator("#items button, #protected-fields dd").count(), 0);
      await verifySurvivingPhone(owner, password, outage);
      assert.deepEqual(failures, []);
    });

  test("Android recovery with the only trusted phone lost and openWallet " + (offline ? "unreachable" : "absent"),
    { timeout: 60_000 }, async t => {
      const { owner, newPage, origin, secret, password, failures, outage } = await deviceFixture(t, offline);
      await owner.click("#account-button");
      await owner.click("#sign-out");
      await owner.waitForSelector("#sign-in-link");
      const { phone: original } = await signInPhone(newPage, origin);
      await original.click("#passphrase-help > summary");
      await original.waitForSelector("#no-recovery-kit");
      assert.equal(await original.isVisible("#recovery-form"), false);
      await original.fill("#passphrase", secret);
      await original.click("#unlock");
      const code = await saveRecoveryCode(original, secret);
      await enrollAndVerify(original, "Original phone", secret, password, outage);
      // The owner can now use only the saved kit and a new phone.
      const { phone: replacement } = await signInPhone(newPage, origin);
      assert.equal(await sessionStatus(original), 200);
      const next = await recoverOnReplacement(replacement, code, secret);
      await verifyRetiredPhone(original);
      await replacement.fill("#passphrase", next);
      await replacement.click("#unlock");
      await enrollAndVerify(replacement, "Replacement phone", next, password, outage);
      assert.deepEqual(failures, []);
      t.diagnostic("Recovery revoked the original phone. Explicit re-enrollment preserved the password at revision 1.");
    });

  for (const trigger of ["the sign-in notice", "the next poll", "sync"]) {
    test("Offline Mode protects a local draft on account change at " + trigger +
      " with openWallet " + (offline ? "unreachable" : "absent"), { timeout: 45_000 }, async t => {
        // The display name is deliberately identical on both accounts.
        const username = "Casey Example";
        const second = { subject: "other-owner", tenant: "synthetic" };
        const { owner, origin, issuer, secret, password, failures } =
          await deviceFixture(t, offline, { username, second });
        if (trigger === "the next poll") await owner.clock.install();
        await owner.click("#account-button");
        await owner.getByRole("link", { name: "Offline Mode" }).click();
        await owner.fill("#passphrase", secret);
        await owner.getByRole("button", { name: "Enable offline access" }).click();
        await owner.getByRole("button", { name: "Device fixture", exact: true }).click();
        await owner.fill("#title", "Local change");
        await owner.click("#save-local");
        const draft = owner.getByRole("button", { name: "Local change · Pending sync", exact: true });
        await draft.click();
        await owner.click("#show-protected");
        await owner.waitForSelector('#password[type="text"]');
        assert.ok(await owner.inputValue("#password") === password);

        const peer = await owner.context().newPage();
        peer.setDefaultTimeout(7_500);
        peer.on("pageerror", error => failures.push(error.name));
        const sameSession = owner.waitForResponse("**/v1/offline-devices/current");
        await peer.goto(origin);
        await peer.waitForSelector("#locked");
        assert.equal((await sameSession).status(), 200);
        assert.ok(await owner.isVisible("#unlocked"), "Reopening the same session should leave the draft open");

        const writes = [];
        owner.on("request", request => {
          if (request.method() !== "GET") writes.push(request.method());
        });
        issuer.setClaims({ sub: second.subject, preferred_username: username });
        const rejected = owner.waitForResponse("**/v1/session");
        if (trigger === "the sign-in notice") {
          await peer.goto(origin + "/auth/login");
          await peer.getByRole("button", { name: "Create personal vault" }).waitFor();
          assert.equal(await peer.textContent("#account-name"), username);
        } else {
          // Complete the redirect without a landing page script to notify other tabs.
          await owner.evaluate(() => { Object.defineProperty(navigator, "onLine", { value: false }); });
          await peer.route(origin + "/assets/vault.mjs", route =>
            route.fulfill({ contentType: "text/javascript", body: "" }), { times: 1 });
          await peer.goto(origin + "/auth/login");
          await peer.waitForURL(origin + "/");
          assert.ok(await owner.isVisible("#unlocked"), "No sign-in notice was sent");
          if (trigger === "the next poll") await owner.clock.fastForward(31_000);
          else await owner.click("#sync");
        }
        assert.equal((await rejected).status(), 401);
        await owner.getByText(/offline copy for another vault/).waitFor();
        assert.equal(await owner.isVisible("#unlocked"), false);
        assert.equal(await owner.isVisible("#offline-unlock"), false);
        assert.equal(await owner.inputValue("#title"), "");
        assert.equal(await owner.textContent("#editor-title"), "Item");
        assert.equal(await owner.textContent("#expiry"), "");
        assert.equal(await owner.locator("#password, #items button, #drafts button").count(), 0);
        const state = await owner.evaluate(async () => {
          const copy = await (await import("/assets/offline-cache.mjs")).readOffline();
          return { suspended: copy.checkedAt === null, drafts: copy.drafts.length };
        });
        assert.deepEqual(state, { suspended: true, drafts: 1 });
        assert.deepEqual(writes, []);
        const replacement = await peer.evaluate(async () => (await (await fetch("/v1/session")).json()).account.subject);
        assert.equal(replacement, second.subject);

        issuer.setClaims({ preferred_username: username });
        await peer.goto(origin + "/auth/login");
        await peer.waitForSelector("#locked");
        await owner.reload();
        await owner.fill("#passphrase", secret);
        await owner.click("#unlock");
        await draft.click();
        await owner.click("#show-protected");
        await owner.waitForSelector('#password[type="text"]');
        assert.ok(await owner.inputValue("#password") === password);
        await peer.fill("#passphrase", secret);
        await peer.click("#unlock");
        await checkSavedLogin(peer, password);
        assert.deepEqual(failures, []);
      });
  }

  test("Android discards a final unlock response after an account switch with openWallet " +
    (offline ? "unreachable" : "absent"), { timeout: 60_000 }, async t => {
      const username = "Casey Example";
      const second = { subject: "other-owner", tenant: "synthetic" };
      const { owner, origin, newPage, issuer, secret, password, failures, outage } =
        await deviceFixture(t, offline, { username, second });
      const { phone } = await signInPhone(newPage, origin);
      await phone.fill("#passphrase", secret);
      await phone.click("#unlock");
      await enrollAndVerify(phone, "Original phone", secret, password, outage);

      await holdAccessCheck(phone, "device-unlock", 2);
      issuer.setClaims({ sub: second.subject, preferred_username: username });
      const replacement = await phone.context().newPage();
      replacement.setDefaultTimeout(7_500);
      replacement.on("pageerror", error => failures.push(error.name));
      await replacement.goto(origin + "/auth/login");
      await replacement.getByRole("button", { name: "Create personal vault" }).waitFor();
      assert.equal(await replacement.textContent("#account-name"), username);
      await phone.waitForSelector("#sign-in-link");
      await releaseAccessCheck(phone);
      for (const id of ["unlocked", "locked", "current-vault", "verification", "device-unlock"]) {
        assert.equal(await phone.isVisible("#" + id), false);
      }
      assert.equal(await phone.textContent("#account-name"), "");
      assert.equal(await phone.locator("#items button, #protected-fields dd").count(), 0);
      const current = await replacement.evaluate(async () => {
        const session = await fetch("/v1/session", { cache: "no-store" });
        const vault = await fetch("/v1/vault", { cache: "no-store" });
        return {
          subject: session.ok && (await session.json()).account.subject,
          empty: vault.ok && (await vault.json()) === null,
        };
      });
      assert.deepEqual(current, { subject: second.subject, empty: true });

      // The original owner's independent profile still opens the saved revision.
      await owner.fill("#passphrase", secret);
      await owner.click("#unlock");
      await checkSavedLogin(owner, password);
      assert.deepEqual(failures, []);
    });

  for (const step of ["finish", "observe", "check", "list", "late reply"]) {
    test("Android travel restriction during " + step + " with openWallet " + (offline ? "unreachable" : "absent"),
      { timeout: 60_000 }, async t => {
        const organization = "team";
        const admin = step === "observe" || step === "check"
          ? { subject: "travel-admin", tenant: "synthetic", managedTravel: { organization, role: "administrator" } }
          : undefined;
        const fixture = await deviceFixture(t, offline, {
          second: admin, managedTravel: admin && { organization, role: "member" },
        });
        const { password, failures, outage } = fixture;
        const { phone } = await approveLockedPhone(fixture, { authTab: true });
        if (step === "check") {
          // The first verification starts a countdown. Its creation and
          // cancellation must use the same clock when travel ends access.
          await phone.clock.install();
          await cacheTravelLogin(phone, fixture);
        }
        await verifyRegisteredPhone(phone);
        const restrict = await travelController(fixture, admin);
        if (step === "finish") {
          await restrictDuringRequest(phone, restrict, step, () => phone.click("#device-unlock"));
        } else if (step === "list") {
          await restrictDuringRequest(phone, restrict, step, async () => {
            await phone.fill("#passphrase", fixture.secret);
            await phone.click("#unlock");
            await checkSavedLogin(phone, password);
            await outage?.verifyLookup(phone);
          });
        } else if (step === "late reply") {
          await holdAccessCheck(phone, "device-unlock", 2);
          await restrict(true);
          await refreshPhonePolicy(phone);
        } else {
          await restrictDuringRecheck(phone, restrict, step, fixture);
        }
        await checkTravelClosed(phone);
        await restrict(false);
        await refreshPhonePolicy(phone);
        await phone.waitForSelector("#device-unlock");
        if (step === "late reply") await releaseAccessCheck(phone);
        if (step === "check") await phone.clock.fastForward(1_100);
        await verifyRegisteredPhone(phone);
        await phone.click("#device-unlock");
        await checkSavedLogin(phone, password);
        await outage?.verifyLookup(phone);
        assert.deepEqual(failures, []);
      });
  }

  test("Android device wrap retirement on passphrase change with openWallet " + (offline ? "unreachable" : "absent"),
    { timeout: 60_000 }, async t => {
      const { owner, newPage, origin, secret, password, failures, outage } = await deviceFixture(t, offline);
      const { phone } = await signInPhone(newPage, origin);
      await phone.fill("#passphrase", secret);
      await phone.click("#unlock");
      await enrollAndVerify(phone, "Original phone", secret, password, outage);

      await owner.fill("#passphrase", secret);
      await owner.click("#unlock");
      await owner.click("#vault-key-settings > summary");
      const next = randomUUID();
      await owner.fill("#rotation-current", secret);
      await owner.fill("#rotation-next", next);
      await owner.fill("#rotation-confirmation", next);
      await invalidateAfterFinish(phone, async () => {
        await owner.click("#rotation-form button[type=submit]");
        await owner.getByText("Vault passphrase changed. Unlock with your new passphrase.", { exact: true }).waitFor();
      });
      assert.equal(await sessionStatus(phone), 401);
      assert.deepEqual(await signInAndListDevices(phone), []);
      await phone.waitForSelector("#ask-device");
      assert.equal(await phone.isVisible("#device-unlock"), false);
      await phone.fill("#passphrase", secret);
      await phone.click("#unlock");
      await phone.waitForSelector('#passphrase[aria-invalid="true"]');
      assert.equal(await phone.locator("#items button, #protected-fields dd").count(), 0);
      await phone.fill("#passphrase", next);
      await phone.click("#unlock");
      await enrollAndVerify(phone, "Re-enrolled phone", next, password, outage);
      assert.deepEqual(failures, []);
      t.diagnostic("The old wrap and passphrase failed. Fresh enrollment opened the same password at revision 1.");
    });

  test("Android device unlock stays separate from shared keys and offline enrollment with openWallet " +
    (offline ? "unreachable" : "absent"), { timeout: 60_000 }, async t => {
      const { owner, newPage, origin, secret, password, outage, failures } = await deviceFixture(t, offline);
      const shared = await createSharedFixture(owner);
      const { phone } = await signInPhone(newPage, origin);
      const enrollments = [];
      const proofs = [];
      phone.on("request", request => {
        if (request.method() !== "POST") return;
        const path = new URL(request.url()).pathname;
        if (path === "/v1/offline-devices") enrollments.push(path);
        if (path === "/v1/trusted-devices/finish") proofs.push(path);
      });
      await phone.fill("#passphrase", secret);
      await phone.click("#unlock");
      await enrollAndVerify(phone, "Personal phone", secret, password, outage);
      async function openPersonal() {
        await phone.click("#unlock-current");
        await checkSavedLogin(phone, password);
        await outage?.verifyLookup(phone);
      }
      await openPersonal();
      await checkSeparateSharedKey(phone, secret, shared);
      assert.equal(proofs.length, 2);
      await openPersonal();
      await checkSeparateOfflineEnrollment(phone, secret, password, enrollments);
      assert.equal(proofs.length, 3);
      await openPersonal();
      assert.equal(proofs.length, 4);
      assert.equal(enrollments.length, 1);
      assert.deepEqual(failures, []);
    });

  test("Android QA renewal, fresh device proof and absolute expiry with openWallet " + (offline ? "unreachable" : "absent"),
    { timeout: 60_000 }, async t => {
      const outage = offline ? unreachableWallet("https://example.invalid") : undefined;
      const { provider, newPage, clock, advance, errors } = await renewableVault(t, {
        trustedAndroidCertificate: Array(32).fill("BA").join(":"), walletLookup: outage?.adapter,
      });
      provider.state.allowed = true;
      const { phone, external, cancelVerification } = await signInPhone(newPage, qaOrigin, { provider: "Test operator" });
      const { secret, password } = await createPersonalLogin(phone);
      await enrollAndVerify(phone, "Renewal phone", secret, password, outage);
      const sessionDeadline = () => phone.evaluate(async () => {
        const response = await fetch("/v1/session", { cache: "no-store" });
        return (await response.json()).expires;
      });
      const deadline = clock() + 86_400_000;
      assert.equal(await sessionDeadline(), deadline);
      const proofs = [];
      phone.on("request", request => {
        const path = new URL(request.url()).pathname;
        if (path === "/v1/trusted-devices/finish") proofs.push(request.method());
      });
      await phone.click("#unlock-current");
      await checkSavedLogin(phone, password);
      await outage?.verifyLookup(phone);
      assert.deepEqual(provider.state.grants, ["authorization_code"]);
      const authorized = phone.waitForResponse("**/v1/trusted-devices/check");
      await advance(phone, 301_000);
      assert.equal((await authorized).status(), 200);
      await phone.getByText("Vault locked after inactivity.", { exact: true }).waitFor();
      await phone.waitForSelector("#device-unlock");
      assert.equal(await sessionDeadline(), deadline);
      assert.deepEqual(provider.state.grants, ["authorization_code", "refresh_token"]);
      assert.equal(await phone.innerText("#current-state"), "Locked");
      await assertVerifiedLock(phone);
      assert.equal(await phone.locator("#items button, #protected-fields dd").count(), 0);
      assert.deepEqual(proofs, ["POST"]);
      cancelVerification();
      await phone.click("#unlock-current");
      await phone.getByText("Verification incomplete", { exact: true }).waitFor();
      assert.equal(await phone.isVisible("#unlocked"), false);
      assert.deepEqual(proofs, ["POST"]);
      await phone.click("#unlock-current");
      await checkSavedLogin(phone, password);
      await outage?.verifyLookup(phone);
      assert.equal(await phone.inputValue("#passphrase"), "");
      assert.deepEqual(proofs, ["POST", "POST"]);
      assert.equal(await sessionStatus(external), 401);

      // Renew and unlock one minute before the absolute deadline. Neither
      // the new assertion nor recent activity may extend the signed-in day.
      await advance(phone, deadline - clock() - 60_000);
      await phone.waitForSelector("#device-unlock");
      assert.equal(await sessionDeadline(), deadline);
      assert.equal(await phone.locator("#items button, #protected-fields dd").count(), 0);
      assert.deepEqual(proofs, ["POST", "POST"]);
      await phone.click("#unlock-current");
      await checkSavedLogin(phone, password);
      await outage?.verifyLookup(phone);
      assert.deepEqual(proofs, ["POST", "POST", "POST"]);
      await advance(phone, 60_000);
      await phone.waitForSelector("#sign-in-link");
      assert.equal(await sessionStatus(phone), 401);
      assert.deepEqual(provider.state.grants, ["authorization_code", "refresh_token", "refresh_token"]);
      assert.equal(await phone.isVisible("#verification"), false);
      assert.equal(await phone.isVisible("#current-vault"), false);
      assert.equal(await phone.textContent("#account-name"), "");
      assert.equal(await phone.locator("#items button, #protected-fields dd").count(), 0);
      assert.equal(provider.state.unexpected, undefined);
      assert.deepEqual(errors, []);
    });

  test("Android recheck failures and recovery with openWallet " + (offline ? "unreachable" : "absent"),
    { timeout: 60_000 }, async t => {
      const { owner: page, secret, password, failures, outage, directory } =
        await deviceFixture(t, offline, { managed: true });
      await page.clock.install();
      await page.setViewportSize({ width: 360, height: 800 });
      await simulatePhone(page);
      await page.fill("#passphrase", secret);
      await page.click("#unlock");
      await enrollAndVerify(page, "Recheck phone", secret, password, outage);
      const check = "**/v1/trusted-devices/check";
      const bar = page.locator("#verification");
      const retry = bar.getByRole("button", { name: "Verify device", exact: true });
      const proofs = [];
      page.on("request", req => {
        if (req.url().endsWith("/trusted-devices/finish")) proofs.push(req.method());
      });
      async function openAgain() {
        await page.click("#unlock-current");
        await bar.getByText("Device verified", { exact: true }).waitFor();
        await checkSavedLogin(page, password);
        await outage?.verifyLookup(page);
      }

      for (const scheduled of [false, true]) {
        await openAgain();
        const count = proofs.length;
        if (scheduled) {
          await page.route(check, route => route.fulfill({ status: 503, json: {} }), { times: 1 });
          await page.clock.fastForward(15_100);
        } else {
          await page.route(check, route => route.abort(), { times: 1 });
          await bar.getByRole("button", { name: "Reverify" }).click();
        }
        await page.waitForSelector("#locked");
        assert.equal(await page.evaluate(() => navigator.onLine), true);
        assert.equal(await page.innerText("#current-state"), "Locked");
        assert.equal(await page.locator("#items button, #protected-fields dd").count(), 0);
        await bar.getByText("Can’t reach openPass").waitFor();
        assert.equal(await bar.getAttribute("data-tone"), "bad");
        assert.equal(await page.isVisible("#device-unlock"), false);
        await page.click("#verification-help");
        const help = page.getByRole("dialog", { name: "Can’t reach openPass" });
        await help.getByText(/could not contact the server/).waitFor();
        await help.getByRole("button", { name: "Close explanation" }).click();
        const listed = page.waitForResponse("**/v1/trusted-devices/list");
        await retry.click();
        assert.equal((await listed).status(), 200);
        await page.waitForSelector("#device-unlock");
        assert.equal(proofs.length, count, "Checking registration must not submit another proof");
        assert.equal(await page.isVisible("#unlocked"), false);
        assert.equal(await bar.getAttribute("data-tone"), "bad");
      }

      await openAgain();
      assert.deepEqual(proofs, ["POST", "POST", "POST"]);
      await directory.reconcile(2, false);
      const denied = page.waitForResponse(check);
      await bar.getByRole("button", { name: "Reverify" }).click();
      assert.equal((await denied).status(), 401);
      await page.waitForSelector("#sign-in-link");
      assert.equal(await bar.isVisible(), false);
      assert.equal(await page.isVisible("#current-vault"), false);
      assert.equal(await page.textContent("#account-name"), "");
      assert.equal(await page.locator("#items button, #protected-fields dd").count(), 0);
      assert.deepEqual(failures, []);
    });

  test("Android rejects a pending Work sign-in after directory reactivation with openWallet " +
    (offline ? "unreachable" : "absent"), { timeout: 45_000 }, async t => {
      const { newPage, origin, owner, secret, password, directory, failures, outage } =
        await deviceFixture(t, offline, { managed: true, configured: true });
      const { phone, external, useAuthTab } = await signInPhone(newPage, origin, { provider: "Work" });
      await phone.click("#account-button");
      await phone.click("#sign-out");
      await phone.waitForSelector("#sign-in-link");
      useAuthTab("/auth/callback/work");

      // Hold the real return after provider approval but before the app gets a session.
      const pending = Promise.withResolvers();
      await phone.route("**/auth/android/redeem", pending.resolve, { times: 1 });
      const denied = phone.waitForResponse("**/auth/android/redeem");
      await phone.click("#sign-in-link");
      const redemption = await pending.promise;
      await directory.reconcile(2, false);
      await directory.reconcile(3, true);
      await redemption.continue();
      assert.equal((await denied).status(), 401);
      await phone.getByText("Sign-in is no longer valid. Start sign-in again from this app.", { exact: true }).waitFor();
      for (const page of [phone, external, owner]) assert.equal(await sessionStatus(page), 401);
      assert.equal(await phone.isVisible("#locked"), false);
      assert.equal(await phone.isVisible("#unlocked"), false);

      const fresh = phone.waitForResponse("**/auth/android/redeem");
      await phone.click("#sign-in-link");
      assert.equal((await fresh).status(), 200);
      await phone.waitForSelector("#locked");
      assert.equal(await phone.isVisible("#unlocked"), false);
      assert.equal(await sessionStatus(external), 401);
      await phone.fill("#passphrase", secret);
      await phone.click("#unlock");
      await checkSavedLogin(phone, password);
      await outage?.verifyLookup(phone);
      assert.deepEqual(failures, []);
    });

  test("Android device trust across directory suspension with openWallet " + (offline ? "unreachable" : "absent"),
    { timeout: 60_000 }, async t => {
      const { owner, newPage, origin, secret, password, failures, outage, directory } =
        await deviceFixture(t, offline, { managed: true });
      const { phone } = await signInPhone(newPage, origin);
      await phone.fill("#passphrase", secret);
      await phone.click("#unlock");
      await enrollAndVerify(phone, "Managed phone", secret, password, outage);
      assert.equal(await sessionStatus(owner), 200);
      await suspendDuringVerification(phone, directory);
      assert.equal(await sessionStatus(owner), 401);
      const fresh = await newPage();
      const denied = await fresh.goto(origin + "/auth/login");
      assert.equal(new URL(denied.url()).pathname, "/auth/callback");
      assert.equal(denied.status(), 401);
      await fresh.goto(origin);
      await fresh.waitForSelector("#sign-in-link");

      await directory.reconcile(3, true);
      const inventory = phone.waitForResponse("**/v1/trusted-devices/list");
      await phone.click("#sign-in-link");
      await phone.waitForSelector("#ask-device");
      const { devices } = await (await inventory).json();
      assert.equal(devices.length, 1);
      assert.equal(devices[0].label, "Managed phone");
      assert.equal(devices[0].eligible, false);
      assert.equal(await phone.isVisible("#device-unlock"), false);
      assert.equal(await phone.isVisible("#unlocked"), false);
      assert.equal(await sessionStatus(owner), 401);
      await phone.fill("#passphrase", secret);
      await phone.click("#unlock");
      await checkSavedLogin(phone, password);
      await outage?.verifyLookup(phone);
      await reenrollAfterBindingChange(phone, secret, password, outage);
      assert.deepEqual(failures, []);
      t.diagnostic("Suspension rejected the pending proof and new sign-in. Reactivation did not reinstate trust.");
    });

  test("Android retries configured SSO in the app after a Work outage with openWallet " +
    (offline ? "unreachable" : "absent"), { timeout: 40_000 }, async t => {
      const { newPage, origin, work, secret, password, outage, failures } = await deviceFixture(t, offline, { configured: true });
      work.setMode("failure");
      const { phone, external } = await signInPhone(newPage, origin, {
        firstProvider: "Work", provider: "Primary sign-in", authTab: true,
      });
      assert.equal(await sessionStatus(external), 401);
      assert.equal(await sessionStatus(phone), 200);
      await phone.fill("#passphrase", secret);
      await phone.click("#unlock");
      await checkSavedLogin(phone, password);
      await outage?.verifyLookup(phone);
      assert.deepEqual(failures, []);
    });

  test("Android keeps the enrolled phone across a service restart and switch to Auth Tab with openWallet " +
    (offline ? "unreachable" : "absent"), { timeout: 65_000 }, async t => {
      const { newPage, origin, owner, secret, password, failures, outage, restart } =
        await deviceFixture(t, offline, { configured: true });
      // Enroll through the App Link flow. Retain this phone's keys and the same Work binding.
      const { phone, external, useAuthTab, cancelVerification } =
        await signInPhone(newPage, origin, { provider: "Work" });
      await phone.fill("#passphrase", secret);
      await phone.click("#unlock");
      await enrollAndVerify(phone, "Existing phone", secret, password, outage);
      await phone.click("#device-unlock");
      await phone.click("#device-settings > summary");
      const before = await registeredPhone(phone);
      await phone.click("#lock");
      await phone.waitForSelector("#locked");

      await restart("original");
      assert.equal(await sessionStatus(phone), 401);
      assert.equal(await sessionStatus(owner), 401);
      useAuthTab("/auth/callback/work");
      const redeemed = [];
      const changes = [];
      phone.on("request", request => {
        const path = new URL(request.url()).pathname;
        if (path === "/auth/android/redeem") redeemed.push(request.method());
        if (path.startsWith("/v1/trusted-devices/")) changes.push(path.split("/").pop());
      });
      assert.deepEqual(await signInAndListDevices(phone), [before]);
      assert.deepEqual(redeemed, ["POST"]);
      await phone.waitForSelector("#device-unlock");
      assert.equal(await phone.inputValue("#passphrase"), "");
      await external.goto(origin);
      await external.waitForSelector("#sign-in-link");
      await verifyRegisteredPhone(phone);
      assert.equal(changes.includes("unlock"), false);

      cancelVerification();
      await phone.click("#unlock-current");
      await phone.getByText("Verification incomplete", { exact: true }).waitFor();
      assert.equal(await phone.isVisible("#locked"), true);
      assert.equal(await phone.locator("#items button, #protected-fields dd").count(), 0);
      assert.equal(changes.includes("finish"), false);
      await phone.click("#unlock-current");
      await checkSavedLogin(phone, password);
      await outage?.verifyLookup(phone);
      await phone.click("#device-settings > summary");
      const after = await registeredPhone(phone);
      assert.deepEqual(after, { ...before, used: after.used });
      assert.ok(after.used > before.used);
      assert.deepEqual(changes.filter(action => ["enroll", "approve", "unlock", "finish"].includes(action)),
        ["unlock", "unlock", "finish"]);
      assert.deepEqual(redeemed, ["POST"]);
      await phone.click("#lock");
      await assertVerifiedLock(phone);
      assert.deepEqual(failures, []);
    });

  test("Android device trust after replacing an SSO binding with openWallet " + (offline ? "unreachable" : "absent"),
    { timeout: 60_000 }, async t => {
      const { newPage, origin, secret, password, failures, outage, work, restart } =
        await deviceFixture(t, offline, { configured: true });
      const { phone, external } = await signInPhone(newPage, origin, { provider: "Work" });
      await phone.fill("#passphrase", secret);
      await phone.click("#unlock");
      await enrollAndVerify(phone, "Work phone", secret, password, outage);

      // A restart alone must preserve eligibility, but a new subject must not inherit it.
      await restart("original");
      assert.equal(await returnThroughWork(phone), true);
      await phone.click("#device-unlock");
      await checkSavedLogin(phone, password);
      await outage?.verifyLookup(phone);
      await phone.click("#lock");
      await phone.waitForSelector("#device-unlock");

      await restart("replacement");
      assert.equal(await sessionStatus(phone), 401);
      const refused = await external.goto(origin + "/auth/login/work");
      assert.equal(new URL(refused.url()).pathname, "/auth/callback/work");
      assert.equal(refused.status(), 401);
      work.setClaims({ sub: "replacement", exp: Math.floor(Date.now() / 1000) + 900 });
      assert.equal(await returnThroughWork(phone), false);
      await phone.waitForSelector("#ask-device");
      assert.equal(await phone.isVisible("#device-unlock"), false);
      assert.equal(await phone.isVisible("#unlocked"), false);
      assert.equal(await phone.locator("#items button, #protected-fields dd").count(), 0);
      await phone.fill("#passphrase", secret);
      await phone.click("#unlock");
      await checkSavedLogin(phone, password);
      await outage?.verifyLookup(phone);
      await reenrollAfterBindingChange(phone, secret, password, outage);
      assert.deepEqual(failures, []);
      t.diagnostic("A restart preserved trust. Removing the binding rejected the old subject and denied inherited trust.");
    });

  test("Android backup restores the login without device trust and openWallet " + (offline ? "unreachable" : "absent"),
    { timeout: 60_000 }, async t => {
      const { newPage, origin, secret, password, failures, outage, restart, database } =
        await deviceFixture(t, offline, { configured: true });
      const { phone } = await signInPhone(newPage, origin, { provider: "Work" });
      await phone.fill("#passphrase", secret);
      await phone.click("#unlock");
      await enrollAndVerify(phone, "Snapshot phone", secret, password, outage);
      const restored = await restoreWithoutDeviceTrust(database, secret, password);

      // Taking the snapshot must not disable the source phone.
      await phone.click("#device-unlock");
      await checkSavedLogin(phone, password);
      await outage?.verifyLookup(phone);
      await phone.click("#lock");
      await phone.waitForSelector("#device-unlock");

      // Keep the same service origin, account, provider and simulated keystore.
      await restart("original", restored);
      assert.equal(await sessionStatus(phone), 401);
      const devices = await signInAndListDevices(phone, { restored: true });
      assert.equal(devices.length, 0);
      await phone.waitForSelector("#ask-device");
      assert.equal(await phone.isVisible("#device-unlock"), false);
      assert.equal(await phone.isVisible("#unlocked"), false);
      assert.equal(await phone.locator("#items button, #protected-fields dd").count(), 0);
      await phone.fill("#passphrase", secret);
      await phone.click("#unlock");
      await checkSavedLogin(phone, password);
      await outage?.verifyLookup(phone);

      const { phone: replacement } = await signInPhone(newPage, origin, { provider: "Work" });
      await replacement.fill("#passphrase", secret);
      await replacement.click("#unlock");
      await enrollAndVerify(replacement, "Restored phone", secret, password, outage);
      assert.deepEqual(failures, []);
      t.diagnostic("No device envelope in snapshot or restore. The source kept trust, the restored vault required approval.");
    });
}

async function webViewFixture(t, offline, { companies, ...options } = {}) {
  const { launchWebView, tapInWebView } = await import("../qualification/android-vault/webview.mjs");
  const tls = await createOidcTls();
  const fixture = companies ? await organizationProfile(t, offline, true, { fixtureTls: tls })
    : await deviceFixture(t, offline, { ...options, fixtureTls: tls });
  const page = await launchWebView(t, { origin: fixture.origin, fixtureCert: tls.cert, failures: fixture.failures });
  return { fixture, page, tapInWebView };
}

// Run only on a named, empty emulator using a separate ADB server.
if (process.env.OPENPASS_WEBVIEW_AVD) {
  for (const offline of [false, true]) {
    const state = offline ? "unreachable" : "absent";
    test("Android WebView checks account and Personal authorization with openWallet " + state,
      { timeout: 150_000 }, async t => {
        const { fixture, page, tapInWebView } = await webViewFixture(t, offline);
        const phone = await openAccountProfile(fixture, { phonePage: page, authTab: true });
        assert.equal(phone, page);
        await checkAccountAndPersonal(fixture, phone, selector => tapInWebView(phone, selector));
      });

    test("Android WebView checks emergency kit activation and both unlock routes with openWallet " + state,
      { timeout: 150_000 }, async t => {
        const view = await webViewFixture(t, offline, { configured: true });
        await checkKitUnlockRoutes(await emergencyPhone(t, { view }));
      });

    test("Android WebView checks another copy with openWallet " + state,
      { timeout: 150_000 }, async t => {
        const { fixture, page } = await webViewFixture(t, offline);
        await checkUnregisteredCopy(fixture, page);
      });

    test("Android WebView checks remote approval against the vault with openWallet " + state,
      { timeout: 150_000 }, async t => {
        const { fixture, page, tapInWebView } = await webViewFixture(t, offline);
        const { owner, failures, password, outage } = fixture;
        const actions = [];
        page.on("request", request => {
          const path = new URL(request.url()).pathname;
          if (path.startsWith("/v1/trusted-devices/")) actions.push(path.split("/").pop());
        });
        // Only the phone uses the shell. The callback uses its own Chromium context.
        const { phone, remove } = await approveLockedPhone(fixture,
          { authTab: true, phonePage: page, tap: tapInWebView });
        assert.equal(phone, page);
        await phone.getByText("Device registered", { exact: true }).waitFor();
        await inPhoneView(phone, "verification-action");
        assert.equal(await phone.textContent("#pair-code"), "");
        assert.equal(await phone.isVisible("#device-request"), false);
        assert.equal(await phone.innerText("#current-state"), "Locked");
        assert.deepEqual(actions.filter(action => action !== "list"), ["enroll", "prove"]);
        const active = await deviceInventory(owner);
        assert.equal(active.length, 1);
        const [registered] = active;
        assert.equal(registered.used, null);
        assert.equal(registered.eligible, true);

        await tapInWebView(phone, "#verification-action");
        await phone.getByText("Device verified", { exact: true }).waitFor();
        await assertVerifiedLock(phone);
        assert.deepEqual(await deviceInventory(owner), [registered]);
        const proof = actions.filter(action => action !== "list");
        assert.deepEqual(proof.slice(0, 5), ["enroll", "prove", "verify", "confirm", "observe"]);
        assert.ok(proof.slice(5).every(action => action === "observe"));
        await tapInWebView(phone, "#device-unlock");
        await checkSavedLogin(phone, password);
        await outage?.verifyLookup(phone);
        const used = await registeredPhone(owner);
        assert.deepEqual(used, { ...registered, used: used.used });
        assert.ok(used.used >= registered.enrolled);
        assert.equal(actions.filter(action => action === "finish").length, 1);

        // Revoke this enrollment in a fresh session, preserving a second phone.
        const { phone: other } = await linkSecondPhone(owner, fixture.newPage, fixture.origin, fixture.secret);
        await phone.click("#lock");
        await assertVerifiedLock(phone);
        await phone.click("#account-button");
        await phone.click("#sign-out");
        await phone.waitForSelector("#sign-in-link");
        const both = await signInAndListDevices(phone);
        assert.equal(both.length, 2);
        assert.deepEqual(both.find(d => d.id === used.id), used);
        const survivor = both.find(d => d.label === "Second phone");
        assert.ok(survivor?.eligible);
        await phone.clock.install();
        await verifyRegisteredPhone(phone);
        await removeLockedPhone(owner, phone, remove, "observe", [survivor]);
        await owner.fill("#passphrase", fixture.secret);
        await owner.click("#unlock");
        await checkSavedLogin(owner, password);
        await approveReturningPhone(phone, fixture, used, survivor, tapInWebView);
        assert.equal(await sessionStatus(other), 200);
        await other.click("#device-unlock");
        await checkSavedLogin(other, password);
        await outage?.verifyLookup(other);
        assert.deepEqual(failures, []);
        t.diagnostic("One approval tap registered the replacement. The second phone still worked. Only the separate unlock updated last use. Revision 1 matched.");
      });
  }
}

test("Android verification status, offline help, retry and account menu at phone width", { timeout: 65_000 }, async t => {
  const { owner: page, secret, password, failures } = await deviceFixture(t, false);
  await page.setViewportSize({ width: 360, height: 800 });
  const cancel = await simulatePhone(page);
  const bar = page.locator("#verification");
  const action = page.locator("#verification-action");
  const requests = [];
  page.on("request", request => {
    const path = new URL(request.url()).pathname;
    if (path.startsWith("/v1/trusted-devices/")) requests.push(path.split("/").pop());
  });
  await page.locator("#ask-device").waitFor();
  assert.equal(await bar.getAttribute("data-tone"), "bad");
  assert.equal(await page.textContent(".wordmark small"), "by Opensoft");
  await page.fill("#passphrase", secret);
  await page.click("#unlock");
  await enrollAndVerify(page, "Mobile fixture", secret, password);
  await assertVerifiedLock(page);
  requests.length = 0;
  await page.context().setOffline(true);
  await bar.getByText("Can’t reach openPass").waitFor();
  assert.equal(await page.isVisible("#device-unlock"), false);
  assert.equal(await action.textContent(), "Verify device");
  await action.click();
  const dialog = page.getByRole("dialog");
  await dialog.waitFor();
  await page.keyboard.press("Escape");
  assert.equal(await bar.getAttribute("data-tone"), "bad");
  await page.click("#verification-help");
  await dialog.getByText(/could not contact the server/).waitFor();
  assert.match(await dialog.innerText(), /Wi-Fi/);
  await dialog.getByRole("button", { name: "Close explanation" }).click();
  assert.equal(await dialog.isVisible(), false);
  await page.route("**/v1/trusted-devices/list", route => route.abort(), { times: 1 });
  const failed = page.waitForEvent("requestfailed", req => req.url().endsWith("/trusted-devices/list"));
  await page.context().setOffline(false);
  await failed;
  await bar.getByText("Can’t reach openPass").waitFor();
  await action.click();
  await page.waitForSelector("#device-unlock");
  assert.equal(await page.isVisible("#locked"), true);
  assert.equal(requests.includes("unlock"), false);
  assert.equal(await bar.getAttribute("data-tone"), "bad");
  // Connectivity can fail between the inventory lookup and the unlock tap
  // even while Android continues to report a working network.
  await page.route("**/v1/trusted-devices/unlock", route => route.abort(), { times: 1 });
  await page.click("#device-unlock");
  await bar.getByText("Can’t reach openPass").waitFor();
  assert.equal(await page.isVisible("#device-unlock"), false);
  assert.equal(await page.isVisible("#unlocked"), false);
  await action.click();
  await page.waitForSelector("#device-unlock");
  assert.equal(await page.isVisible("#locked"), true);
  assert.equal(requests.filter(x => x === "unlock").length, 1);
  assert.equal(requests.includes("finish"), false);
  cancel();
  await page.click("#device-unlock");
  await bar.getByText("Verification incomplete").waitFor();
  assert.equal(await page.isVisible("#unlocked"), false);
  await page.click("#device-unlock");
  await bar.getByText("Device verified", { exact: true }).waitFor();
  assert.equal(await bar.getAttribute("data-tone"), "good");
  assert.match(await page.innerText("#verification-detail"), /Next server check in \d+s/);
  assert.equal(await action.textContent(), "Reverify");
  const changes = await bar.locator("#verification-state").evaluateHandle(label => {
    const seen = [];
    const observer = new MutationObserver(() => seen.push(label.textContent));
    observer.observe(label, { childList: true, characterData: true, subtree: true });
    return { seen, observer };
  });
  const callsBefore = requests.filter(x => x === "unlock").length;
  const verified = page.waitForResponse("**/v1/trusted-devices/check");
  await action.click();
  assert.equal((await verified).status(), 200);
  await bar.getByText(/Next server check in/).waitFor();
  const scheduled = page.waitForResponse("**/v1/trusted-devices/check", { timeout: 23_000 });
  const previous = await page.textContent("#verification-detail");
  await page.waitForFunction(text => document.getElementById("verification-detail").textContent !== text, previous);
  assert.equal((await scheduled).status(), 200);
  await bar.getByText(/Next server check in/).waitFor();
  assert.equal(await action.getAttribute("aria-disabled"), null);
  assert.equal(await action.evaluate(button => button === document.activeElement), true);
  assert.deepEqual(await changes.evaluate(({ seen, observer }) => {
    observer.disconnect();
    return seen;
  }), [], "Routine access checks must not repeatedly announce verification");
  await changes.dispose();
  assert.equal(requests.filter(x => x === "unlock").length, callsBefore);
  await checkSavedLogin(page, password);
  await page.click("#show");
  const account = page.getByRole("button", { name: "Account menu", exact: true });
  await account.focus();
  await page.keyboard.press("Enter");
  assert.equal(await account.getAttribute("aria-expanded"), "true");
  assert.deepEqual(await page.locator("#account-panel :is(a,button)").allInnerTexts(),
    ["Vaults", "Offline Mode", "Account", "Sign out"]);
  assert.equal(await page.getByRole("link", { name: "Offline Mode" }).getAttribute("href"), "/offline/");
  assert.equal(await page.textContent("#account-name"), "operator-synthetic");
  assert.ok(await page.getByRole("button", { name: "Sign out" }).isVisible());
  await page.keyboard.press("Escape");
  assert.equal(await account.getAttribute("aria-expanded"), "false");
  assert.equal(await account.evaluate(el => el === document.activeElement), true);
  await page.route("**/v1/trusted-devices/check", route => route.abort(), { times: 1 });
  await action.click();
  await page.waitForSelector("#locked");
  assert.equal(await page.locator("#protected-fields dd").count(), 0);
  assert.notEqual(await bar.getAttribute("data-tone"), "good");
  await account.click();
  await page.click("#sign-out");
  await page.waitForSelector("#sign-in-link");
  assert.equal(await bar.isVisible(), false);
  assert.equal(await page.isVisible("#account-panel"), false);
  assert.equal(await page.isVisible("#current-vault"), false);
  assert.equal(await page.textContent("#account-name"), "");
  assert.equal(await page.textContent("#profile-name"), "");
  assert.deepEqual(failures, []);
});

test("Android build header keeps the account menu on screen at large text sizes", { timeout: 60_000 }, async t => {
  const { owner: page, failures } = await deviceFixture(t, false, { username: "Alex Rivera" });
  // Only sites paired with one APK render the version badge.
  assert.equal(await page.locator(".vault-build").count(), 0);
  await page.locator(".vault-brand").evaluate(brand => {
    const build = document.createElement("div");
    build.className = "vault-build";
    const label = document.createElement("b");
    label.textContent = "Test 3.9";
    const version = document.createElement("small");
    version.textContent = "v0.1.0-qa.9";
    build.append(label, version);
    brand.append(build);
  });
  const account = page.getByRole("button", { name: "Account menu", exact: true });
  for (const [width, font] of [[320, 16], [360, 20], [369, 24], [390, 24], [432, 24], [520, 32], [768, 16]]) {
    await page.setViewportSize({ width, height: 800 });
    await page.evaluate(px => { document.documentElement.style.fontSize = px + "px"; }, font);
    await account.click();
    const panel = await page.locator("#account-panel").boundingBox();
    assert.ok(panel && panel.x >= 0 && panel.x + panel.width <= width,
      "Account menu clipped at " + width + "px with " + font + "px text");
    await inPhoneView(page, "vaults-button");
    await inPhoneView(page, "sign-out");
    await page.keyboard.press("Escape");
    assert.equal(await account.getAttribute("aria-expanded"), "false");
  }
  await page.setViewportSize({ width: 360, height: 575 });
  await page.evaluate(() => { document.documentElement.style.fontSize = "32px"; });
  await account.click();
  const menu = await page.locator("#account-panel").boundingBox();
  assert.ok(menu && menu.y + menu.height <= 575, "Menu extends below the short screen");
  for (const target of ["vaults-button", "/offline/", "profile-button", "sign-out"]) {
    await page.keyboard.press("Tab");
    const active = await page.evaluate(() => document.activeElement.id || document.activeElement.getAttribute("href"));
    assert.equal(active, target);
  }
  await inPhoneView(page, "sign-out");
  assert.deepEqual(failures, []);
});

test("Personal organization menu and lock controls at phone width", { timeout: 60_000 }, async t => {
  const username = "Alex Rivera";
  const { owner: page, secret, password, failures } = await deviceFixture(t, false, { username });
  await page.setViewportSize({ width: 360, height: 800 });
  const menu = page.getByRole("button", { name: "Account menu", exact: true });
  const current = page.getByRole("region", { name: "Current vault" });
  const unlock = current.getByRole("button", { name: "Unlock vault", exact: true });
  const lock = current.getByRole("button", { name: "Lock vault", exact: true });
  assert.equal(await current.locator("#current-state").innerText(), "Locked");
  await unlock.click();
  assert.equal(await page.evaluate(() => document.activeElement.id), "passphrase");
  assert.equal(await page.isVisible("#unlocked"), false);
  await simulatePhone(page);
  await page.waitForSelector("#ask-device");
  await page.fill("#passphrase", secret);
  await page.click("#unlock");
  async function checkFocus() {
    await lock.waitFor();
    assert.equal(await page.evaluate(() => document.activeElement.id), "choose-vault");
    const bounds = await lock.boundingBox();
    assert.ok(bounds.y >= 0 && bounds.y + bounds.height <= page.viewportSize().height);
  }
  await checkFocus();
  await enrollAndVerify(page, "Personal phone", secret, password);
  await unlock.click();
  await page.getByText("Device verified", { exact: true }).waitFor();
  await checkFocus();
  assert.equal(await current.locator("#current-state").innerText(), "Unlocked");
  assert.equal(await page.inputValue("#passphrase"), "");
  assert.ok(await page.evaluate(() => document.querySelector("#verification").getBoundingClientRect().bottom <=
    document.querySelector("#current-vault").getBoundingClientRect().top));
  await menu.click();
  assert.equal(await page.innerText("#account-name"), username);
  assert.ok(await page.locator("#account-name").evaluate(label => {
    const style = getComputedStyle(label);
    return Number(style.fontWeight) >= 700 && parseFloat(style.fontSize) > parseFloat(getComputedStyle(label.nextElementSibling).fontSize);
  }));
  await page.getByRole("button", { name: "Vaults", exact: true }).click();
  const vaults = page.getByRole("dialog", { name: "Vaults" });
  await vaults.waitFor();
  assert.equal(await vaults.locator("li").count(), 1);
  assert.match(await vaults.locator('[aria-current="true"]').innerText(), /Personal/);
  await vaults.getByRole("button", { name: "Add vault" }).click();
  const add = page.getByRole("dialog", { name: "Add vault" });
  await add.getByText("Already added").waitFor();
  assert.equal(await add.getByRole("button", { name: "Create personal vault" }).count(), 0);
  await add.getByRole("button", { name: "Back to vaults" }).click();
  assert.equal(await current.locator("#current-state").innerText(), "Unlocked");
  assert.equal(await vaults.getByRole("link", { name: "Shared vaults" }).getAttribute("href"), "/shared/");
  await vaults.locator(".vault-choice").click();
  await current.getByRole("button", { name: /Personal/ }).click();
  await vaults.waitFor();
  await page.keyboard.press("Escape");
  await menu.click();
  await page.getByRole("button", { name: "Account", exact: true }).click();
  const profile = page.getByRole("dialog", { name: "Account" });
  await profile.getByText(username, { exact: true }).waitFor();
  await profile.getByRole("button", { name: "Manage trusted devices" }).click();
  assert.equal(await page.locator("#device-settings").evaluate(node => node.open), true);
  await lock.click();
  assert.equal(await current.locator("#current-state").innerText(), "Locked");
  assert.equal(await page.isVisible("#unlocked"), false);
  await page.waitForSelector("#device-unlock");
  await unlock.click();
  await checkSavedLogin(page, password);
  await page.click("#show");
  await page.setViewportSize({ width: 320, height: 740 });
  await menu.click();
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  await page.getByRole("button", { name: "Account", exact: true }).click();
  await profile.waitFor();
  await page.context().setOffline(true);
  await page.waitForSelector("#locked");
  assert.equal(await profile.isVisible(), false);
  assert.equal(await current.locator("#current-state").innerText(), "Locked");
  await page.context().setOffline(false);
  await page.waitForSelector("#device-unlock");
  assert.equal(await page.isVisible("#unlocked"), false);
  await menu.click();
  await page.click("#sign-out");
  await page.waitForSelector("#sign-in-link");
  assert.equal(await current.isVisible(), false);
  assert.equal(await page.textContent("#account-name"), "");
  assert.equal(await page.textContent("#profile-name"), "");
  assert.deepEqual(failures, []);
});

for (const outage of [false, true]) {
  const mode = outage ? "unreachable" : "absent";
  test("Android ignores a timed-out verification during a fresh retry with openWallet " + mode,
    { timeout: 50_000 }, async t => {
      const fixture = await deviceFixture(t, outage);
      const { phone } = await approveLockedPhone(fixture);
      await phone.clock.install();
      await phone.reload();
      const bar = phone.locator("#verification");
      await bar.getByText("Device registered", { exact: true }).waitFor();
      const verify = bar.getByRole("button", { name: "Verify device", exact: true });
      const actions = [];
      phone.on("request", request => {
        const path = new URL(request.url()).pathname;
        if (path.startsWith("/v1/trusted-devices/")) actions.push(path.split("/").pop());
      });
      // Delay only the simulated phone's signed replies. Keep the real request
      // IDs, timeout, challenge handling and HTTPS service in the loop.
      await phone.evaluate(() => {
        const send = window.simulateDevice;
        window.pendingProofs = [];
        window.simulateDevice = async message => {
          const result = await send(message);
          if (message.action === "verifyOnly") {
            await new Promise(resolve => window.pendingProofs.push(resolve));
          }
          return result;
        };
      });
      await verify.click();
      await phone.waitForFunction(() => window.pendingProofs.length === 1);
      await phone.clock.fastForward(90_001);
      await bar.getByText("Verification incomplete", { exact: true }).waitFor();
      assert.equal(await bar.getAttribute("data-tone"), "bad");
      assert.equal(await phone.isVisible("#locked"), true);
      assert.deepEqual(actions, ["verify"]);

      await verify.click();
      await phone.waitForFunction(() => window.pendingProofs.length === 2);
      await phone.evaluate(() => window.pendingProofs.shift()());
      assert.equal(await phone.innerText("#verification-state"), "Checking device…");
      assert.equal(await phone.isVisible("#unlocked"), false);
      assert.equal(await phone.locator("#items button, #protected-fields dd").count(), 0);
      assert.deepEqual(actions, ["verify", "verify"]);
      await phone.evaluate(() => window.pendingProofs.shift()());
      await bar.getByText("Device verified", { exact: true }).waitFor();
      await assertVerifiedLock(phone);
      assert.deepEqual(actions, ["verify", "verify", "confirm", "observe"]);

      await phone.click("#unlock-current");
      await checkSavedLogin(phone, fixture.password);
      assert.equal(actions.filter(action => action === "finish").length, 1);
      await fixture.outage?.verifyLookup(phone);
      assert.deepEqual(fixture.failures, []);
    });

  test("Android verifies a locked device without key release with openWallet " + mode, { timeout: 70_000 }, async t => {
    const { owner: page, password, secret, failures } = await deviceFixture(t, outage);
    await page.setViewportSize({ width: 360, height: 800 });
    assert.equal(await page.isVisible("#qualification"), false);
    await page.addInitScript(() => {
      window.openPassKeyCheck = { postMessage(value) {
        if (value === "status") this.onmessage({ data: "qualified" });
      } };
    });
    const cancel = await simulatePhone(page);
    await page.getByText("Device qualified", { exact: true }).waitFor();
    assert.equal(await page.getAttribute("#qualify-device", "href"), "openpass-local://device-security/check-phone");
    await page.waitForSelector("#ask-device");
    assert.equal(await page.isVisible("#device-unlock"), false);
    await page.fill("#passphrase", secret);
    await page.click("#unlock");
    await enrollAndVerify(page, "Locked test", secret, password);
    await assertVerifiedLock(page);
    // A new page must not inherit the prior page's verification.
    await page.reload();
    await page.waitForSelector("#device-unlock");
    const requests = [];
    page.on("request", req => {
      const path = new URL(req.url()).pathname;
      if (path.startsWith("/v1/trusted-devices/")) requests.push(path.split("/").pop());
    });
    const bar = page.locator("#verification");
    const action = page.locator("#verification-action");
    await bar.getByText("Device registered", { exact: true }).waitFor();
    assert.equal(await action.textContent(), "Verify device");
    cancel();
    await action.click();
    await bar.getByText("Verification incomplete").waitFor();
    assert.equal(await page.isVisible("#locked"), true);
    await action.click();
    await bar.getByText("Device verified", { exact: true }).waitFor();
    assert.equal(await bar.getAttribute("data-tone"), "good");
    assert.equal(await page.isVisible("#locked"), true);
    assert.equal(await page.isVisible("#unlocked"), false);
    assert.equal(await page.locator("#protected-fields dd").count(), 0);
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
    assert.deepEqual(requests, ["verify", "verify", "confirm", "observe"]);
    const again = page.waitForResponse("**/trusted-devices/observe");
    await action.click();
    assert.equal((await again).status(), 200);
    await bar.getByText(/Next server check in/).waitFor();
    if (!outage) {
      const scheduled = await page.waitForResponse("**/trusted-devices/observe", { timeout: 21_000 });
      assert.equal(scheduled.status(), 200);
    }
    assert.equal(await page.isVisible("#locked"), true);
    assert.equal(requests.includes("unlock"), false);
    assert.equal(requests.includes("finish"), false);
    await page.context().setOffline(true);
    await bar.getByText("Can’t reach openPass").waitFor();
    assert.equal(await page.isVisible("#locked"), true);
    await page.context().setOffline(false);
    await bar.getByText("Device registered", { exact: true }).waitFor();
    assert.equal(await bar.getAttribute("data-tone"), "bad");
    await action.click();
    await bar.getByText("Device verified", { exact: true }).waitFor();
    await page.click("#unlock-current");
    await checkSavedLogin(page, password);
    assert.equal(requests.filter(r => r === "unlock").length, 1);
    assert.equal(requests.filter(r => r === "finish").length, 1);
    assert.deepEqual(failures, []);
  });
}

test("Android manual lock rechecks without unlocking and ignores an old check after denial", { timeout: 50_000 }, async t => {
  const { owner: page, password, secret, failures } = await deviceFixture(t, false);
  await page.clock.install();
  await simulatePhone(page);
  await page.waitForSelector("#ask-device");
  await page.fill("#passphrase", secret);
  await page.click("#unlock");
  const calls = [];
  page.on("request", req => {
    const path = new URL(req.url()).pathname;
    if (path.startsWith("/v1/trusted-devices/")) calls.push(path.split("/").pop());
  });
  await enrollAndVerify(page, "Lock test", secret, password);
  await assertVerifiedLock(page);
  assert.equal(calls.at(-1), "check");
  assert.equal(calls.filter(action => action === "finish").length, 1);

  const check = "**/v1/trusted-devices/check";
  calls.length = 0;
  const next = page.waitForResponse(check);
  await page.clock.fastForward(15_100);
  assert.equal((await next).status(), 200);
  await assertVerifiedLock(page);
  assert.deepEqual(calls, ["check"]);

  await page.click("#unlock-current");
  await checkSavedLogin(page, password);
  assert.equal(calls.filter(action => action === "unlock").length, 1);
  assert.equal(calls.filter(action => action === "finish").length, 1);

  // Hold an authorized pre-lock reply. Deny the new post-lock request first.
  await holdAccessCheck(page, "verification-action", 1);
  calls.length = 0;
  await page.route(check, route => route.fulfill({ status: 403, json: {} }), { times: 1 });
  await page.click("#lock");
  await page.getByText("Device access unavailable", { exact: true }).waitFor();
  await releaseAccessCheck(page);
  await page.clock.fastForward(15_100);
  assert.deepEqual(calls, ["check"]);
  assert.equal(await page.getAttribute("#verification", "data-tone"), "bad");
  assert.equal(await page.isVisible("#device-unlock"), false);
  assert.equal(await page.isVisible("#locked"), true);
  assert.equal(await page.locator("#items button, #protected-fields dd").count(), 0);
  assert.deepEqual(failures, []);
});

test("Android qualification pulses five times only on a fresh successful return", { timeout: 40_000 }, async t => {
  const { owner: page, failures } = await deviceFixture(t, false);
  await page.setViewportSize({ width: 360, height: 800 });
  await page.addInitScript(() => {
    window.openPassKeyCheck = {
      postMessage(request) {
        if (request === "status") this.onmessage({ data: "unchecked" });
      },
    };
  });
  const panel = page.locator("#qualification");
  const label = page.locator("#qualification-state");
  const send = data => page.evaluate(status => window.openPassKeyCheck.onmessage({ data: status }), data);
  const count = () => panel.evaluate(row => row.getAnimations().length);

  await page.emulateMedia({ reducedMotion: "no-preference" });
  await page.reload();
  await page.waitForSelector("#locked");
  await send("incomplete");
  await send("highlight");
  assert.equal(await label.textContent(), "Checks incomplete");
  assert.equal(await count(), 0);
  await send("qualified");
  assert.equal(await count(), 0);
  await send("highlight");
  await send("highlight");
  assert.equal(await label.textContent(), "Device qualified");
  assert.equal(await label.getAttribute("role"), "status");
  const timing = await panel.evaluate(row => row.getAnimations().map(animation => {
    const { iterations, duration } = animation.effect.getTiming();
    return { iterations, duration };
  }));
  assert.deepEqual(timing, [{ iterations: 5, duration: 900 }]);
  await panel.evaluate(row => Promise.all(row.getAnimations().map(item => item.finished)));
  await send("highlight");
  assert.equal(await count(), 0);
  assert.equal(await label.textContent(), "Device qualified");
  assert.equal(await page.isVisible("#locked"), true);
  assert.equal(await page.isVisible("#unlocked"), false);
  // A restored result arrives after the private storage read, with no fresh-run signal.
  await page.reload();
  await page.waitForSelector("#locked");
  await send("qualified");
  assert.equal(await label.textContent(), "Device qualified");
  assert.equal(await count(), 0);
  assert.equal(await page.isVisible("#locked"), true);
  assert.equal(await page.isVisible("#unlocked"), false);
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.reload();
  await page.waitForSelector("#locked");
  await send("qualified");
  await send("highlight");
  assert.equal(await count(), 0);
  assert.equal(await label.textContent(), "Device qualified");
  assert.deepEqual(failures, []);
});

async function connectLoopbackClient(page) {
  // A loopback-only runner has a real reachable vault but no default route.
  // Set only the Chromium online signal. All requests still reach the server.
  if (!await page.evaluate(() => navigator.onLine)) {
    const cdp = await page.context().newCDPSession(page);
    await cdp.send("Network.enable");
    await cdp.send("Network.overrideNetworkState", {
      offline: false, connectionType: "wifi", latency: 1, downloadThroughput: -1, uploadThroughput: -1,
    });
    await page.waitForFunction(() => navigator.onLine);
  }
  return page;
}

async function startApprovalDesktop(t, fixture, windowsMode) {
  const { origin, fixturePin, failures } = fixture;
  const temp = await mkdtemp(join(tmpdir(), "openpass-desktop-approval-"));
  const app = windowsMode ? windowsApproval(t, temp, fixture, windowsMode)
    : desktopSession(linuxLauncher(temp, origin, fixturePin));
  t.after(async () => {
    try {
      await app.close();
    } finally {
      await rm(temp, { recursive: true, force: true, maxRetries: 6, retryDelay: 100 });
    }
  });
  return async function signIn(role) {
    const page = await connectLoopbackClient(await app.launch(role));
    page.setDefaultTimeout(7_500);
    page.on("pageerror", error => failures.push(error.name));
    if (role === "approver") await page.clock.install();
    await page.click("#sign-in-link");
    if (fixture.work) await page.getByRole("link", { name: "Primary sign-in", exact: true }).click();
    await page.waitForSelector("#locked");
    assert.equal(await page.evaluate(() => typeof window.openPassDevice), "undefined");
    assert.equal(await page.isVisible("#device-unlock"), false);
    return page;
  };
}

async function approveFromDesktop(t, fixture, mode) {
  const signIn = await startApprovalDesktop(t, fixture, mode);
  const approver = await signIn("approver");
  const newPage = async options => connectLoopbackClient(await fixture.newPage(options));
  const { phone, remove } = await approveLockedPhone({ ...fixture, owner: approver, newPage });
  await remove.waitFor();
  await verifyRegisteredPhone(phone);
  return { signIn, approver, newPage, phone };
}

// The Linux job provisions its Chromium wrapper. Windows app mode uses
// disposable Edge profiles. Only an isolated runner may invoke the executable.
const windowsMode = process.env.OPENPASS_TEST_WINDOWS_APPROVAL;
const linuxApproval = process.env.OPENPASS_TEST_LINUX_APPROVAL === "1";
if (linuxApproval || windowsMode) {
  assert.equal(process.platform, windowsMode ? "win32" : "linux");
  assert.ok(!(linuxApproval && windowsMode));
  if (windowsMode) assert.ok(["edge", "launcher"].includes(windowsMode));
  const desktop = windowsMode ? "Windows" : "Linux";
  for (const offline of [false, true]) {
    const status = offline ? "unreachable" : "absent";
    test(desktop + " desktop approval and recovery during phone unlock with openWallet " + status, { timeout: 90_000 }, async t => {
      const fixture = await deviceFixture(t, offline, { channel: windowsMode ? "msedge" : "chromium" });
      const { owner, secret, password, failures, outage } = fixture;
      await owner.fill("#passphrase", secret);
      await owner.click("#unlock");
      const kit = await saveRecoveryCode(owner, secret);
      await owner.click("#account-button");
      await owner.click("#sign-out");
      await owner.waitForSelector("#sign-in-link");

      const { signIn, approver, phone } = await approveFromDesktop(t, fixture, windowsMode);
      await phone.click("#device-unlock");
      await checkSavedLogin(phone, password);
      await outage?.verifyLookup(phone);
      await phone.click("#lock");
      await assertVerifiedLock(phone);

      await approver.click("#lock");
      await openPickerBeforeRecovery(approver, secret, "Device fixture", password);
      await outage?.verifyLookup(approver);
      const replacement = await signIn("recovery");
      const next = randomUUID();
      assert.equal(await sessionStatus(approver), 200);
      await invalidateAfterFinish(phone, () => recoverWithKit(replacement, kit, next));
      await checkRecoveryWhileOpen(approver);
      await verifyRetiredPhone(phone);
      assert.equal(await sessionStatus(approver), 401);
      outage?.assertNoFurtherRequests();

      await replacement.fill("#passphrase", secret);
      await replacement.click("#unlock");
      await replacement.waitForSelector('#passphrase[aria-invalid="true"]');
      assert.equal(await replacement.locator("#items button, #protected-fields dd").count(), 0);
      await replacement.fill("#passphrase", next);
      await replacement.click("#unlock");
      await replacement.click("#device-settings summary");
      await replacement.getByText("No trusted devices", { exact: true }).waitFor();
      assert.equal(await replacement.locator("#device-list li").count(), 0);
      await checkSavedLogin(replacement, password);
      await outage?.verifyLookup(replacement);
      assert.deepEqual(failures, []);
      t.diagnostic("Desktop recovery denied the delayed phone unlock and preserved the login at revision 1.");
    });

    test(desktop + " desktop approval and targeted removal during phone unlock with openWallet " + status,
      { timeout: 90_000 }, async t => {
        const fixture = await deviceFixture(t, offline, { channel: windowsMode ? "msedge" : "chromium" });
        const { origin, secret, password, failures, outage } = fixture;
        const { approver, newPage, phone: survivor } = await approveFromDesktop(t, fixture, windowsMode);
        const [first] = await deviceInventory(approver);
        assert.equal(first.eligible, true);
        assert.equal(first.used, null);
        const { phone } = await linkSecondPhone(approver, newPage, origin, secret, { authTab: true });
        await verifyRegisteredPhone(phone);
        assert.equal((await deviceInventory(approver)).length, 2);

        // Check the same session while the successful response is still held.
        // The phone has had no chance to process a denial or clear its cookie.
        await invalidateAfterFinish(phone, async () => {
          assert.equal(await sessionStatus(phone), 200);
          await removeSecondPhone(approver);
          assert.equal(await sessionStatus(phone), 401);
        });
        assert.equal(await phone.isVisible("#verification"), false);
        await verifyRetiredPhone(phone);
        assert.equal(await sessionStatus(approver), 200);
        assert.deepEqual(await deviceInventory(approver), [first]);
        await checkSavedLogin(approver, password);
        await outage?.verifyLookup(approver);

        assert.equal(await sessionStatus(survivor), 200);
        await survivor.click("#device-unlock");
        await checkSavedLogin(survivor, password);
        await outage?.verifyLookup(survivor);
        assert.deepEqual(failures, []);
        t.diagnostic("Removal denied the pending unlock. The desktop and other phone retained revision 1.");
      });
  }
}

// The account bridge can sign only the dedicated proof. Never hand the vault
// bridge its key or let this fixture provide an agreement point on this path.
async function simulateAccountPhone(page, { refuseProof = false, missingHardware = false, deviceName = "QA phone" } = {}) {
  const accounts = new Map();
  await page.exposeFunction("simulateAccount", ({ action, id, nonce, scope, peer }) => {
    assert.equal(peer, undefined);
    if (action === "suggestName") return { name: deviceName };
    if (action === "create" && !accounts.has(scope)) accounts.set(scope, simulatedIdentity());
    const identity = accounts.get(scope);
    if (action === "lookup" || action === "create") {
      return identity ? { id: identity.device.id, signing: identity.device.signing } : {};
    }
    assert.equal(action, "verifyOnly");
    assert.equal(identity.device.id, id);
    // A successful platform prompt can still leave the signing key unavailable.
    if (refuseProof) return null;
    return { proof: sign("sha256", Buffer.from("openpass-account-device-v1:" + nonce),
      identity.signing.privateKey).toString("base64url") };
  });
  await page.addInitScript(unsupported => {
    window.openPassAccount = {
      async postMessage(data) {
        const message = JSON.parse(data);
        if (unsupported && message.action !== "lookup") throw new Error("Unexpected account operation");
        const reply = unsupported ? { unavailable: "hardware" } : { value: await window.simulateAccount(message) };
        this.onmessage({ data: JSON.stringify({ request: message.request, ...reply }) });
      },
    };
  }, missingHardware);
}

async function openAccountProfile(fixture, options) {
  const phonePage = options?.phonePage ?? await fixture.newPage({ viewport: { width: 360, height: 750 }, hasTouch: true });
  await simulateAccountPhone(phonePage, options);
  const { phone } = await signInPhone(fixture.newPage, fixture.origin, {
    phonePage, directoryFirst: true, missingHardware: options?.missingHardware, provider: options?.provider,
    authTab: options?.authTab,
  });
  return phone;
}

async function registerProfile(page, label) {
  await page.getByRole("button", { name: "Register device", exact: true }).click();
  await page.fill("#account-device-name", label);
  await page.click("#register-phone button[type=submit]");
}

async function emergencyPhone(t, { view, clock } = {}) {
  const fixture = view?.fixture ?? await deviceFixture(t, false, { configured: true, clock });
  const page = view?.page ?? await fixture.newPage({ viewport: { width: 360, height: 750 }, hasTouch: true });
  await simulateAccountPhone(page, { deviceName: "QA Fold" });
  const { phone, cancelVerification } = await signInPhone(fixture.newPage, fixture.origin,
    { phonePage: page, authTab: !!view, provider: "Primary sign-in", directoryFirst: true });
  const press = view ? selector => view.tapInWebView(phone, selector) : selector => phone.click(selector);
  if (!view) phone.setDefaultTimeout(8000);
  await registerProfile(phone, "QA Fold");
  await phone.waitForSelector("#verification[data-tone=good]");
  await phone.click("#choose-vault");
  await openDeviceSettings(phone, fixture.secret);
  await phone.click("#kit-settings summary");
  assert.equal(await phone.isVisible("#kit-phone"), false);
  await allowThisPhone(phone, press);
  await phone.waitForSelector("#kit-phone");
  return { fixture, phone, cancelVerification, press };
}

async function generatePhoneKit(phone, press = selector => phone.click(selector)) {
  await press("#kit-phone");
  await phone.waitForSelector("#kit-view");
  assert.equal(await phone.isEnabled("#kit-activate"), false);
  assert.equal(await phone.isEnabled("#kit-confirm-saved"), false);
  await press("#kit-view");
  const code = await phone.inputValue("#kit-code");
  assert.ok(/^OP1-[A-Za-z0-9_-]{43}$/.test(code));
  assert.equal(await phone.isEnabled("#kit-activate"), false);
  await press("#kit-confirm-saved");
  assert.equal(await phone.isChecked("#kit-confirm-saved"), true);
  return code;
}

async function checkKitUnlockRoutes({ phone, fixture, cancelVerification, press }) {
  const before = vaultSnapshot(fixture.database);
  const [prior] = await deviceInventory(phone);
  const payloads = [];
  phone.on("request", req => {
    if (new URL(req.url()).pathname.includes("/v1/") && req.postData()) payloads.push(req.postData());
  });
  cancelVerification();
  await press("#kit-phone");
  await phone.locator("#kit-feedback").filter({ hasText: "Phone confirmation incomplete" }).waitFor();
  assert.equal(await phone.isVisible("#kit-view"), false);
  assert.deepEqual(vaultSnapshot(fixture.database), before);
  const code = await generatePhoneKit(phone, press);
  cancelVerification();
  await press("#kit-activate");
  await phone.locator("#kit-feedback").filter({ hasText: "Activation cancelled" }).waitFor();
  assert.equal(await phone.isChecked("#kit-confirm-saved"), false);
  assert.deepEqual(vaultSnapshot(fixture.database), before);
  assert.deepEqual(await deviceInventory(phone), [prior]);
  await press("#kit-confirm-saved");
  const activated = phone.waitForResponse("**/v1/trusted-devices/kit_activate");
  await press("#kit-activate");
  assert.equal((await activated).status(), 200);
  await phone.getByText(/Emergency kit active.*Verify this phone again/).waitFor();
  assert.equal(await phone.inputValue("#kit-code"), "");
  assert.ok(payloads.every(body => !body.includes(code) && !body.includes(fixture.secret)));
  await press("#verification-action");
  await phone.waitForSelector("#verification[data-tone=good]");
  await press("#choose-vault");
  await press("#device-unlock");
  await checkSavedLogin(phone, fixture.password);
  assert.equal(await phone.innerText("#kit-badge"), "Active");
  await fixture.outage?.verifyLookup(phone);
  await press("#device-settings summary");
  const grants = await deviceInventory(phone);
  assert.equal(grants.length, 1);
  assert.notEqual(grants[0].id, prior.id);
  assert.equal(grants[0].label, prior.label);
  assert.ok(grants[0].eligible && grants[0].linked && grants[0].used);
  await press("#lock");
  await press("#choose-vault");
  await phone.fill("#passphrase", fixture.secret);
  await press("#unlock");
  await checkSavedLogin(phone, fixture.password);
  await fixture.outage?.verifyLookup(phone);
  assert.equal(vaultSnapshot(fixture.database).login, before.login);
  assert.deepEqual(fixture.failures, []);
}

test("Android phone kit cancels safely and preserves both Personal unlock routes", { timeout: 65_000 }, async t => {
  await checkKitUnlockRoutes(await emergencyPhone(t));
});

function editKitFixture(directory, operation) {
  const db = new DatabaseSync(join(directory, "vault.sqlite"));
  try { return operation(db); }
  finally { db.close(); }
}

function phoneGrantState(directory) {
  return editKitFixture(directory, db => {
    const rows = db.prepare("SELECT * FROM vault_trusted_devices ORDER BY id").all();
    return { count: rows.length, digest: createHash("sha256").update(JSON.stringify(rows)).digest("hex") };
  });
}

async function checkKitReentry(phone, fixture, badge) {
  await phone.click("#verification-action");
  await phone.waitForSelector("#verification[data-tone=good]");
  await phone.click("#choose-vault");
  await phone.click("#device-unlock");
  await checkSavedLogin(phone, fixture.password);
  assert.equal(await phone.innerText("#kit-badge"), badge);
  await phone.click("#lock");
  await phone.click("#choose-vault");
  await phone.fill("#passphrase", fixture.secret);
  await phone.click("#unlock");
  await checkSavedLogin(phone, fixture.password);
  assert.equal(await phone.innerText("#kit-badge"), badge);
}

// Advance only this disposable service when the signed request arrives.
// Keep the browser clock and its five-minute idle lock independent.
for (const expired of [false, true]) {
  const boundary = expired ? "at expiry" : "one millisecond before expiry";
  test("Android phone kit initial confirmation " + boundary, { timeout: 55_000 }, async t => {
    let now;
    const { fixture, phone } = await emergencyPhone(t, { clock: () => now ?? Date.now() });
    const before = vaultSnapshot(fixture.database);
    const grant = phoneGrantState(fixture.database);
    now = Date.now();
    const path = "**/v1/trusted-devices/kit_open";
    await phone.route(path, route => {
      now += expired ? 90_000 : 89_999;
      return route.continue();
    }, { times: 1 });
    const reply = phone.waitForResponse(path);
    await phone.click("#kit-phone");
    assert.equal((await reply).status(), expired ? 403 : 200);
    if (expired) {
      await phone.locator("#kit-feedback").filter({ hasText: "Phone confirmation incomplete" }).waitFor();
      assert.equal(await phone.isVisible("#kit-view"), false);
      assert.equal(await phone.isVisible("#kit-activate"), false);
      assert.equal(await phone.isVisible("#unlocked"), true);
    } else {
      await phone.waitForSelector("#kit-view");
      assert.equal(await phone.isEnabled("#kit-activate"), false);
    }
    assert.deepEqual(vaultSnapshot(fixture.database), before);
    assert.deepEqual(phoneGrantState(fixture.database), grant);
    await phone.click("#lock");
    await checkKitReentry(phone, fixture, "Not set up");
    assert.deepEqual(fixture.failures, []);
  });

  test("Android phone kit saved activation " + boundary, { timeout: 55_000 }, async t => {
    let now;
    const { fixture, phone } = await emergencyPhone(t, { clock: () => now ?? Date.now() });
    const before = vaultSnapshot(fixture.database);
    const grant = phoneGrantState(fixture.database);
    now = Date.now();
    const opened = phone.waitForResponse("**/v1/trusted-devices/kit_open");
    await generatePhoneKit(phone);
    const { renewal } = await (await opened).json();
    assert.equal(renewal.expires, now + 600_000);
    const path = "**/v1/trusted-devices/kit_activate";
    await phone.route(path, route => {
      now = renewal.expires - (expired ? 0 : 1);
      return route.continue();
    }, { times: 1 });
    const reply = phone.waitForResponse(path);
    await phone.click("#kit-activate");
    assert.equal((await reply).status(), expired ? 403 : 200);
    if (expired) {
      await phone.getByText(/Could not confirm activation.*check Emergency kit/).waitFor();
      assert.deepEqual(vaultSnapshot(fixture.database), before);
      assert.deepEqual(phoneGrantState(fixture.database), grant);
    } else {
      await phone.getByText(/Emergency kit active.*Verify this phone again/).waitFor();
      const next = phoneGrantState(fixture.database);
      assert.equal(next.count, 1);
      assert.notEqual(next.digest, grant.digest);
    }
    assert.equal(await phone.inputValue("#kit-code"), "");
    assert.equal(await phone.evaluate(() => sessionStorage.getItem("openpass-saved-kit-activation") === null), true);
    await checkKitReentry(phone, fixture, expired ? "Not set up" : "Active");
    assert.equal(vaultSnapshot(fixture.database).login, before.login);
    assert.deepEqual(fixture.failures, []);
  });
}

for (const [method, delayedTap] of [["phone", false], ["passphrase", false], ["phone", true]]) {
  const scenario = delayedTap ? "refuses a download before the expiry timer runs" : "clears the expired " + method + " copy";
  test("Android phone kit active screen " + scenario, { timeout: 45_000 }, async t => {
    let offset = 0;
    const { fixture, phone } = await emergencyPhone(t, { clock: () => Date.now() + offset });
    const before = vaultSnapshot(fixture.database);
    const grant = phoneGrantState(fixture.database);
    await phone.clock.install();
    if (method === "phone") await generatePhoneKit(phone);
    else await generateByPassphrase(phone, fixture.secret);
    const id = await proposedKitId(phone);
    let commits = 0;
    phone.on("request", req => {
      if (req.url().endsWith("/kit_activate") || req.url().endsWith("/recovery-kit")) commits++;
    });

    // Trusted activity keeps Personal open without renewing the confirmation.
    for (let step = 0; step < 2; step++) {
      offset += 200_000;
      await phone.clock.fastForward(200_000);
      await phone.keyboard.press("Tab");
      assert.equal(await phone.isEnabled("#kit-activate"), true);
    }
    await phone.focus("#kit-download");
    offset += 201_000;
    if (delayedTap) {
      await phone.clock.setSystemTime(await phone.evaluate(() => Date.now() + 201_000));
      const downloaded = await phone.evaluate(() => {
        let clicked = false;
        const original = HTMLAnchorElement.prototype.click;
        HTMLAnchorElement.prototype.click = () => { clicked = true; };
        try { document.querySelector("#kit-download").click(); }
        finally { HTMLAnchorElement.prototype.click = original; }
        return clicked;
      });
      assert.equal(downloaded, false);
    } else await phone.clock.fastForward(201_000);
    await phone.getByText("Kit setup expired. Generate a new emergency kit.", { exact: true }).waitFor();
    await assertFocus(phone.locator("#kit-settings summary"));
    assert.equal(await phone.isVisible("#unlocked"), true);
    assert.equal(await phone.inputValue("#kit-code"), "");
    assert.equal(await phone.isVisible("#kit-download"), false);
    assert.equal(await phone.isVisible("#kit-activate"), false);
    assert.equal(await phone.isChecked("#kit-confirm-saved"), false);
    assert.equal(await phone.evaluate(() => sessionStorage.getItem("openpass-saved-kit-activation")), null);
    assert.equal(commits, 0);
    assert.deepEqual(vaultSnapshot(fixture.database), before);
    assert.deepEqual(phoneGrantState(fixture.database), grant);
    await generatePhoneKit(phone);
    assert.notEqual(await proposedKitId(phone), id);
    assert.deepEqual(fixture.failures, []);
  });
}

test("Android phone kit resumed replacement expires with the original kit still active", { timeout: 55_000 }, async t => {
  let offset = 0;
  const { fixture, phone, originalId, activeKit, originalGrant } =
    await startKitReplacement(t, { clock: () => Date.now() + offset });
  await phone.clock.install();
  await generatePhoneKit(phone);
  const advance = async elapsed => {
    offset += elapsed;
    const checked = phone.waitForResponse("**/v1/trusted-devices/account_check");
    await phone.clock.fastForward(elapsed);
    assert.equal((await checked).status(), 200);
  };
  await advance(301_000);
  await phone.getByText("Vault locked after inactivity.", { exact: true }).waitFor();
  await phone.click("#choose-vault");
  await phone.fill("#passphrase", fixture.secret);
  await phone.click("#unlock");
  await phone.waitForSelector("#kit-saved-copy");
  await phone.check("#kit-confirm-saved");
  await advance(200_000);
  await phone.keyboard.press("Tab");
  await advance(100_000);
  await phone.getByText("Kit setup expired. Generate a new emergency kit.", { exact: true }).waitFor();
  assert.equal(await phone.innerText("#kit-active-id"), "Active kit ID: " + originalId);
  assert.equal(await phone.isVisible("#kit-activate"), false);
  assert.equal(await phone.isVisible("#kit-phone"), true);
  assert.deepEqual(vaultSnapshot(fixture.database), activeKit);
  assert.deepEqual(phoneGrantState(fixture.database), originalGrant);
  assert.deepEqual(fixture.failures, []);
});

async function expireDuringKitPrompt(phone, advance) {
  await phone.exposeFunction("delayKitPrompt", advance);
  await phone.evaluate(() => {
    const simulate = window.simulateDevice;
    window.simulateDevice = async message => {
      if (message.action === "verify") {
        window.simulateDevice = simulate;
        await window.delayKitPrompt();
      }
      return simulate(message);
    };
  });
  await phone.click("#kit-activate");
  await phone.getByText("Kit setup expired. Generate a new emergency kit.", { exact: true }).waitFor();
  assert.equal(await phone.isVisible("#kit-activate"), false);
  assert.equal(await phone.evaluate(() => sessionStorage.getItem("openpass-saved-kit-activation")), null);
}

async function delayKitResponse(phone, advance) {
  await phone.exposeFunction("delayKitDelivery", advance);
  await phone.evaluate(() => {
    const send = window.fetch;
    window.fetch = async (...args) => {
      const response = await send(...args);
      if (response.url.endsWith("/trusted-devices/kit_open") && response.ok) {
        window.fetch = send;
        await window.delayKitDelivery();
      }
      return response;
    };
  });
}

for (const [scenario, elapsed, delay, latePrompt = false] of [
  ["requires saved-copy confirmation again", 301_000, 0],
  ["discards an expired request", 601_000, 0],
  ["counts time spent delivering the setup response", 590_000, 12_000],
  ["checks expiry again after the system prompt", 590_000, 0, true],
]) {
  test("Android phone kit idle lock " + scenario,
    { timeout: 60_000 }, async t => {
      let offset = 0;
      const { fixture, phone, cancelVerification } = await emergencyPhone(t, { clock: () => Date.now() + offset });
      const before = vaultSnapshot(fixture.database);
      const grant = phoneGrantState(fixture.database);
      await phone.clock.install();
      const expired = elapsed + delay >= 600_000;
      if (delay) await delayKitResponse(phone, async () => {
        offset += delay;
        await phone.clock.fastForward(delay);
      });
      const code = await generatePhoneKit(phone);
      const savedLabel = await phone.innerText("#kit-proposed-id");
      const sealed = () => phone.evaluate(value => {
        const pending = sessionStorage.getItem("openpass-saved-kit-activation");
        return pending === null ? "absent" : pending.includes(value) ? "plaintext" : "sealed";
      }, code);
      let commits = 0;
      phone.on("request", request => {
        if (request.url().endsWith("/trusted-devices/kit_activate")) commits++;
      });

      offset += elapsed;
      const checked = phone.waitForResponse("**/v1/trusted-devices/account_check");
      await phone.clock.fastForward(elapsed);
      assert.equal((await checked).status(), 200);
      await phone.getByText("Vault locked after inactivity.", { exact: true }).waitFor();
      await assertVerifiedLock(phone, "#home-heading");
      assert.equal(await phone.inputValue("#kit-code"), "");
      assert.equal(await phone.isChecked("#kit-confirm-saved"), false);
      assert.equal(await sealed(), "sealed");
      assert.deepEqual(phoneGrantState(fixture.database), grant);
      await phone.click("#choose-vault");
      await phone.click("#device-unlock");
      await phone.waitForSelector("#unlocked");
      if (expired) {
        await phone.waitForFunction(() => sessionStorage.getItem("openpass-saved-kit-activation") === null);
        await phone.click("#kit-settings summary");
        await phone.waitForSelector("#kit-phone");
        assert.equal(await phone.isVisible("#kit-activate"), false);
        assert.equal(await phone.innerText("#kit-badge"), "Not set up");
      } else {
        await phone.waitForSelector("#kit-saved-copy");
        assert.equal(await phone.innerText("#kit-proposed-id"), savedLabel);
        assert.equal(await phone.inputValue("#kit-code"), "");
        assert.equal(await phone.isVisible("#kit-view"), false);
        assert.equal(await phone.isChecked("#kit-confirm-saved"), false);
        assert.equal(await phone.isEnabled("#kit-activate"), false);
        await phone.check("#kit-confirm-saved");
        if (latePrompt) {
          await expireDuringKitPrompt(phone, async () => {
            offset += 12_000;
            await phone.clock.fastForward(12_000);
          });
        } else {
          cancelVerification();
          await phone.click("#kit-activate");
          await phone.locator("#kit-feedback").filter({ hasText: "Activation cancelled" }).waitFor();
        }
        assert.equal(await phone.isChecked("#kit-confirm-saved"), false);
      }
      assert.equal(commits, 0);
      assert.deepEqual(vaultSnapshot(fixture.database), before);
      if (expired || latePrompt) await generatePhoneKit(phone);
      else await phone.check("#kit-confirm-saved");
      await phone.click("#kit-activate");
      await phone.getByText(/Emergency kit active.*Verify this phone again/).waitFor();
      assert.equal(commits, 1);
      assert.equal(await sealed(), "absent");
      await checkKitReentry(phone, fixture, "Active");
      assert.equal(vaultSnapshot(fixture.database).login, before.login);
      assert.deepEqual(fixture.failures, []);
    });
}

for (const scenario of ["revocation", "failed grant write", "altered envelope", "replay", "revoked registration"]) {
  test("Android phone kit protects Personal against " + scenario, { timeout: 55_000 }, async t => {
    const { phone, fixture } = await emergencyPhone(t);
    const before = vaultSnapshot(fixture.database);
    const initialGrant = phoneGrantState(fixture.database);
    assert.equal(initialGrant.count, 1);
    const code = await generatePhoneKit(phone);
    if (scenario === "revoked registration") {
      editKitFixture(fixture.database, db => db.exec("DELETE FROM account_devices"));
    }
    if (scenario === "revocation") {
      editKitFixture(fixture.database, db => db.exec("DELETE FROM vault_trusted_devices"));
    }
    if (scenario === "failed grant write") {
      // Reject just the new grant after the key update and retirement trigger.
      editKitFixture(fixture.database, db => db.exec(`CREATE TRIGGER skip_test_renewal
        BEFORE INSERT ON vault_trusted_devices BEGIN SELECT RAISE(IGNORE); END;`));
    }
    const path = "**/v1/trusted-devices/kit_activate";
    if (scenario === "altered envelope") {
      await phone.route(path, route => {
        const payload = route.request().postDataJSON();
        payload.iv = randomBytes(12).toString("base64url");
        return route.continue({ postData: JSON.stringify(payload) });
      });
    }
    const result = phone.waitForResponse(path);
    await phone.click("#kit-activate");
    const response = await result;
    if (scenario === "replay") {
      assert.equal(response.status(), 200);
      const saved = vaultSnapshot(fixture.database);
      const grant = phoneGrantState(fixture.database);
      // Repeat the body in the pinned, signed-in test browser. A separate
      // HTTP client would not use this fixture's loopback certificate pin.
      const again = await phone.evaluate(async body => {
        const { csrf } = await (await fetch("/v1/session")).json();
        const repeat = await fetch("/v1/trusted-devices/kit_activate", {
          method: "POST", headers: { "X-CSRF-Token": csrf, "Content-Type": "application/json" }, body,
        });
        return repeat.status;
      }, response.request().postData());
      assert.equal(again, 403);
      assert.deepEqual(vaultSnapshot(fixture.database), saved);
      assert.deepEqual(phoneGrantState(fixture.database), grant);
      // Exercise actual recovery only in this disposable browser fixture.
      await phone.click("#choose-vault");
      const replacement = randomBytes(24).toString("hex");
      await recoverWithKit(phone, code, replacement);
      await phone.click("#choose-vault");
      await phone.fill("#passphrase", replacement);
      await phone.click("#unlock");
      await checkSavedLogin(phone, fixture.password);
      assert.equal(vaultSnapshot(fixture.database).login, before.login);
    } else {
      assert.equal(response.status(), scenario === "failed grant write" ? 409 : 403);
      assert.deepEqual(vaultSnapshot(fixture.database), before);
      const grants = phoneGrantState(fixture.database);
      if (scenario === "revocation") assert.equal(grants.count, 0);
      else if (scenario === "revoked registration") {
        assert.equal(editKitFixture(fixture.database,
          db => db.prepare("SELECT COUNT(*) AS n FROM account_devices").get().n), 0);
        assert.ok(grants.count === 0 || grants.digest === initialGrant.digest);
      } else assert.deepEqual(grants, initialGrant);
    }
    assert.deepEqual(fixture.failures, []);
  });
}

test("Android phone kit stops before activation if the proposed phone permission cannot decrypt", { timeout: 45_000 }, async t => {
  const { phone, fixture } = await emergencyPhone(t);
  const before = vaultSnapshot(fixture.database);
  const grant = phoneGrantState(fixture.database);
  await generatePhoneKit(phone);
  let commits = 0;
  phone.on("request", req => {
    if (req.url().endsWith("/trusted-devices/kit_activate")) commits++;
  });
  await phone.evaluate(() => {
    const call = window.simulateDevice;
    window.simulateDevice = async message => {
      const answer = await call(message);
      if (message.action === "verify") answer.shared = "A".repeat(43);
      return answer;
    };
  });
  await phone.click("#kit-activate");
  await phone.locator("#kit-feedback").filter({ hasText: "Activation cancelled" }).waitFor();
  assert.equal(commits, 0);
  assert.deepEqual(vaultSnapshot(fixture.database), before);
  assert.deepEqual(phoneGrantState(fixture.database), grant);
  assert.deepEqual(fixture.failures, []);
});

test("Android phone kit remains accessible after a lost activation response", { timeout: 55_000 }, async t => {
  const { phone, fixture } = await emergencyPhone(t);
  const before = vaultSnapshot(fixture.database);
  await generatePhoneKit(phone);
  // Simulate the connection breaking after the database commits.
  await phone.evaluate(() => {
    const send = window.fetch;
    window.fetch = async (...args) => {
      const response = await send(...args);
      if (response.url.endsWith("/trusted-devices/kit_activate") && response.ok) throw new TypeError("Network error");
      return response;
    };
  });
  await phone.click("#kit-activate");
  await phone.getByText(/Could not confirm activation.*check Emergency kit/).waitFor();
  await phone.click("#verification-action");
  await phone.waitForSelector("#verification[data-tone=good]");
  await phone.click("#choose-vault");
  await phone.click("#device-unlock");
  await checkSavedLogin(phone, fixture.password);
  assert.equal(await phone.innerText("#kit-badge"), "Active");
  assert.equal(vaultSnapshot(fixture.database).login, before.login);
  assert.deepEqual(fixture.failures, []);
});

test("Android phone kit can start after a phone unlock with a fresh proof", { timeout: 55_000 }, async t => {
  const { phone, fixture, cancelVerification } = await emergencyPhone(t);
  const before = vaultSnapshot(fixture.database);
  await phone.click("#lock");
  await phone.click("#choose-vault");
  await phone.click("#device-unlock");
  await phone.waitForSelector("#unlocked");
  await phone.click("#kit-settings summary");
  cancelVerification();
  await phone.click("#kit-phone");
  await phone.locator("#kit-feedback").filter({ hasText: "Phone confirmation incomplete" }).waitFor();
  assert.equal(await phone.isVisible("#kit-view"), false);
  await generatePhoneKit(phone);
  await phone.click("#kit-activate");
  await phone.getByText(/Emergency kit active.*Verify this phone again/).waitFor();
  await phone.click("#verification-action");
  await phone.waitForSelector("#verification[data-tone=good]");
  await phone.click("#choose-vault");
  await phone.click("#device-unlock");
  await checkSavedLogin(phone, fixture.password);
  assert.equal(await phone.innerText("#kit-badge"), "Active");
  assert.equal(vaultSnapshot(fixture.database).login, before.login);
  assert.deepEqual(fixture.failures, []);
});

for (const offline of [false, true]) {
  test("Android phone kit renews only its own grant and recovery retires it with openWallet " +
    (offline ? "unreachable" : "absent"), { timeout: 90_000 }, async t => {
    const fixture = await deviceFixture(t, offline, { configured: true });
    const { database, outage, password, secret } = fixture;
    const before = vaultSnapshot(database);
    const phone = await openAccountProfile(fixture, { provider: "Primary sign-in" });
    const firstId = await registerAndGrantPersonal(phone, secret, "Kit phone");
    await phone.click("#device-unlock");
    await checkSavedLogin(phone, password);
    await outage?.verifyLookup(phone);

    const peer = await openAccountProfile(fixture, { provider: "Primary sign-in" });
    await registerProfile(peer, "Peer phone");
    await peer.waitForSelector("#verification[data-tone=good]");
    await peer.click("#choose-vault");
    await openDeviceSettings(peer, secret);
    await allowThisPhone(peer);
    const prior = await deviceInventory(peer);
    assert.equal(prior.length, 2);
    assert.ok(prior.some(grant => grant.id === firstId));
    assert.equal(await sessionStatus(peer), 200);

    await phone.click("#kit-settings summary");
    const code = await generatePhoneKit(phone);
    assert.equal(await sessionStatus(peer), 200);
    assert.equal(phoneGrantState(database).count, 2);
    await phone.click("#kit-activate");
    await phone.getByText(/Emergency kit active.*Verify this phone again/).waitFor();
    assert.equal(await sessionStatus(peer), 401);
    assert.equal(await sessionStatus(phone), 200);
    assert.equal(phoneGrantState(database).count, 1);
    assert.equal(vaultSnapshot(database).login, before.login);
    await peer.click("#verification-action");
    await signBackInLocked(peer);
    await verifyRegisteredAccount(peer, "Peer phone");
    assert.equal(await peer.isVisible("#device-unlock"), false);
    outage?.assertNoFurtherRequests();

    await phone.click("#verification-action");
    await phone.waitForSelector("#verification[data-tone=good]");
    await phone.click("#choose-vault");
    await phone.click("#device-unlock");
    await checkSavedLogin(phone, password);
    await outage?.verifyLookup(phone);
    await phone.click("#device-settings summary");
    const renewed = await deviceInventory(phone);
    assert.equal(renewed.length, 1);
    assert.equal(renewed[0].label, "Kit phone");
    assert.ok(renewed[0].eligible && renewed[0].linked && renewed[0].used);
    assert.ok(prior.every(grant => grant.id !== renewed[0].id));

    // A kit activation may renew a grant. Actual recovery must retire it.
    await phone.click("#lock");
    await phone.click("#choose-vault");
    const replacement = randomUUID();
    await recoverWithKit(phone, code, replacement);
    assert.equal(phoneGrantState(database).count, 0);
    assert.equal(await sessionStatus(peer), 401);
    outage?.assertNoFurtherRequests();
    await verifyRegisteredAccount(phone, "Kit phone");
    await unlockAfterReplacement(phone, secret, replacement);
    await checkSavedLogin(phone, password);
    await outage?.verifyLookup(phone);
    assert.equal(vaultSnapshot(database).login, before.login);
    assert.deepEqual(fixture.failures, []);
  });
}

async function startKitReplacement(t, options) {
  const { fixture, phone } = await emergencyPhone(t, options);
  const original = await generatePhoneKit(phone);
  const originalId = await proposedKitId(phone);
  await phone.click("#kit-activate");
  await phone.getByText(/Emergency kit active.*Verify this phone again/).waitFor();
  await phone.click("#verification-action");
  await phone.waitForSelector("#verification[data-tone=good]");
  await phone.click("#choose-vault");
  await phone.click("#device-unlock");
  await phone.waitForSelector("#unlocked");
  const activeKit = vaultSnapshot(fixture.database);
  const originalGrant = phoneGrantState(fixture.database);
  await phone.click("#kit-settings summary");
  assert.equal(await phone.innerText("#kit-active-id"), "Active kit ID: " + originalId);
  await phone.click("#kit-replace");
  return { fixture, phone, original, originalId, activeKit, originalGrant };
}

async function proposedKitId(phone) {
  const label = await phone.innerText("#kit-proposed-id");
  const id = /^New kit ID: ([A-F0-9]{4}(?:-[A-F0-9]{4}){3})[.]/.exec(label)?.[1];
  assert.ok(id);
  return id;
}

async function loseActivationReply(phone, usePhone, commit) {
  await phone.evaluate(({ endpoint, commit }) => {
    const send = window.fetch;
    window.fetch = async (...args) => {
      if (!String(args[0]?.url ?? args[0]).endsWith(endpoint)) return send(...args);
      window.fetch = send;
      if (commit && !(await send(...args)).ok) throw new Error("Unexpected activation error");
      throw new TypeError("Connection lost");
    };
  }, { endpoint: usePhone ? "/trusted-devices/kit_activate" : "/vault/recovery-kit", commit });
  await phone.click("#kit-activate");
  await phone.getByText(/Could not confirm activation.*Keep both copies.*Compare the active kit ID/).waitFor();
  assert.equal(await phone.inputValue("#kit-code"), "");
  assert.equal(await phone.textContent("#kit-active-id"), "");
  assert.equal(await phone.textContent("#kit-proposed-id"), "");
  assert.equal(await phone.evaluate(() => sessionStorage.getItem("openpass-saved-kit-activation")), null);
}

async function generateByPassphrase(phone, secret) {
  await phone.fill("#kit-passphrase", secret);
  await phone.click("#kit-form button");
  await phone.click("#kit-view");
  const code = await phone.inputValue("#kit-code");
  assert.ok(code.startsWith("OP1-"));
  await phone.check("#kit-confirm-saved");
  return code;
}

async function checkKitRecovery(phone, fixture, code, login) {
  await phone.click("#lock");
  await phone.click("#choose-vault");
  const replacement = randomUUID();
  await recoverWithKit(phone, code, replacement);
  await phone.click("#choose-vault");
  await unlockAfterReplacement(phone, fixture.secret, replacement);
  await checkSavedLogin(phone, fixture.password);
  assert.equal(await phone.textContent("#kit-active-id"), "");
  assert.equal(vaultSnapshot(fixture.database).login, login);
  assert.deepEqual(fixture.failures, []);
}

for (const method of ["phone", "passphrase"]) {
  for (const commit of [false, true]) {
    const timing = commit ? "after" : "before";
    test("Android phone kit identifies the usable copy on " + method + " interruption " + timing + " commit",
      { timeout: 65_000 }, async t => {
        const { fixture, phone, original, originalId, activeKit, originalGrant } = await startKitReplacement(t);
        const usePhone = method === "phone";
        const proposal = usePhone ? await generatePhoneKit(phone) : await generateByPassphrase(phone, fixture.secret);
        const nextId = await proposedKitId(phone);
        assert.notEqual(nextId, originalId);
        assert.ok(proposal !== original);
        assert.equal(await phone.innerText("#kit-active-id"), "Active kit ID: " + originalId);
        await loseActivationReply(phone, usePhone, commit);
        const after = vaultSnapshot(fixture.database);
        assert.equal(after.key !== activeKit.key, commit);
        assert.equal(after.login, activeKit.login);
        assert.equal(originalGrant.digest !== phoneGrantState(fixture.database).digest, commit);
        if (usePhone) {
          await phone.click("#verification-action");
          await phone.waitForSelector("#verification[data-tone=good]");
          await phone.click("#choose-vault");
          await phone.click("#device-unlock");
        } else {
          await phone.click("#choose-vault");
          await phone.fill("#passphrase", fixture.secret);
          await phone.click("#unlock");
        }
        await checkSavedLogin(phone, fixture.password);
        await phone.waitForSelector("#kit-active-id");
        assert.equal(await phone.innerText("#kit-active-id"), "Active kit ID: " + (commit ? nextId : originalId));
        assert.equal(await phone.isVisible("#kit-activate"), false);
        await checkKitRecovery(phone, fixture, commit ? proposal : original, activeKit.login);
      });
  }
}

test("Android phone kit replacement rollback preserves the previous working kit and phone", { timeout: 65_000 }, async t => {
  const { fixture, phone, original, activeKit, originalGrant } = await startKitReplacement(t);
  const next = await generatePhoneKit(phone);
  assert.ok(original !== next);
  editKitFixture(fixture.database, db => db.exec(`CREATE TRIGGER skip_replacement_grant
    BEFORE INSERT ON vault_trusted_devices BEGIN SELECT RAISE(IGNORE); END;`));
  const committed = phone.waitForResponse("**/v1/trusted-devices/kit_activate");
  await phone.click("#kit-activate");
  assert.equal((await committed).status(), 409);
  await phone.getByText(/Could not confirm activation.*check Emergency kit/).waitFor();
  assert.deepEqual(vaultSnapshot(fixture.database), activeKit);
  assert.deepEqual(phoneGrantState(fixture.database), originalGrant);
  await phone.click("#verification-action");
  await phone.waitForSelector("#verification[data-tone=good]");
  await phone.click("#choose-vault");
  await phone.click("#device-unlock");
  await checkSavedLogin(phone, fixture.password);
  await checkKitRecovery(phone, fixture, original, activeKit.login);
});

test("Android account suggests the phone name and changes Personal access without a second passphrase", { timeout: 65_000 }, async t => {
  const fixture = await deviceFixture(t, false, { configured: true });
  const phone = await openAccountProfile(fixture, { provider: "Primary sign-in", deviceName: "  QA’s  Fold 📱 " });
  const snapshot = vaultSnapshot(fixture.database);
  await phone.getByRole("button", { name: "Register device", exact: true }).click();
  await phone.waitForSelector("#account-device-name");
  assert.equal(await phone.inputValue("#account-device-name"), "QAs Fold");
  await phone.click("#register-phone button[type=submit]");
  await phone.waitForSelector("#verification[data-tone=good]");
  assert.equal(await phone.isVisible("#personal-switch"), false);
  await phone.click("#choose-vault");
  await openDeviceSettings(phone, fixture.secret);
  await phone.evaluate(() => {
    document.querySelector("#this-device-passphrase").addEventListener("focus", () => { window.secondPrompt = true; });
  });
  await allowThisPhone(phone);
  assert.equal(await phone.evaluate(() => window.secondPrompt), undefined);
  const [grant] = await deviceInventory(phone);
  assert.equal(grant.label, "QAs Fold");
  assert.equal(grant.used, null);
  assert.ok(grant.linked && grant.eligible);
  await phone.click("#lock");
  assert.equal(await phone.isVisible("#personal-switch"), false);
  await phone.click("#choose-vault");
  await phone.click("#device-unlock");
  await checkSavedLogin(phone, fixture.password);
  assert.deepEqual(vaultSnapshot(fixture.database), snapshot);
  assert.deepEqual(fixture.failures, []);
});

test("Android account switch cancels safely, rejects a late proof and never asks again for a passphrase", { timeout: 65_000 }, async t => {
  const fixture = await deviceFixture(t, true, { configured: true });
  const page = await fixture.newPage({ viewport: { width: 360, height: 740 }, hasTouch: true });
  await simulateAccountPhone(page, { deviceName: "" });
  const { phone, cancelVerification } = await signInPhone(fixture.newPage, fixture.origin,
    { phonePage: page, provider: "Primary sign-in", directoryFirst: true });
  const before = vaultSnapshot(fixture.database);
  await phone.getByRole("button", { name: "Register device", exact: true }).click();
  await phone.waitForSelector("#account-device-name");
  assert.ok((await phone.inputValue("#account-device-name")).trim());
  await phone.fill("#account-device-name", "My phone");
  await phone.click("#register-phone button[type=submit]");
  await phone.waitForSelector("#verification[data-tone=good]");
  await phone.click("#choose-vault");
  await openDeviceSettings(phone, fixture.secret);
  await phone.waitForSelector("#personal-switch:enabled");
  assert.equal(await phone.innerText("#permission-phone"), "My phone");
  const approvals = [];
  phone.on("request", req => { if (req.url().endsWith("/trusted-devices/approve")) approvals.push(1); });
  cancelVerification();
  await phone.click("#personal-switch");
  await phone.waitForSelector('#personal-switch:enabled[aria-checked="false"]');
  assert.equal(await phone.isVisible("#approve-this-device"), false);
  assert.deepEqual(await deviceInventory(phone), []);
  await holdAccessCheck(phone, "personal-switch", 1, "prove");
  await phone.click("#lock");
  await phone.waitForSelector("#home-heading");
  await releaseAccessCheck(phone);
  await phone.click("#choose-vault");
  await phone.waitForSelector("#ask-device");
  assert.deepEqual(approvals, []);
  await openDeviceSettings(phone, fixture.secret);
  assert.deepEqual(await deviceInventory(phone), []);
  assert.deepEqual(vaultSnapshot(fixture.database), before);
  assert.deepEqual(fixture.failures, []);
});

test("Android account registration in another profile cannot reuse or replace the original phone", { timeout: 65_000 }, async t => {
  await checkUnregisteredCopy(await deviceFixture(t, true));
});

async function checkUnregisteredCopy(fixture, phonePage) {
  const original = await openAccountProfile(fixture);
  const green = "#verification[data-tone=good]";
  await original.getByText("Device not registered", { exact: true }).waitFor();
  await registerProfile(original, "Original");
  await original.waitForSelector(green);
  const other = await openAccountProfile(fixture, { refuseProof: true, phonePage, authTab: Boolean(phonePage) });
  const detail = other.locator("#verification-detail");
  await other.getByRole("button", { name: "Register device", exact: true }).waitFor();
  assert.equal(await detail.innerText(), "This copy of openPass isn’t registered");
  await other.click("#verification-help");
  assert.match(await other.innerText("#verification-tips"), /original app/);
  await other.click("#verification-close");
  const requests = [];
  other.on("request", request => {
    const path = new URL(request.url()).pathname;
    if (path.startsWith("/v1/trusted-devices/")) requests.push(path.split("/").pop());
  });
  await registerProfile(other, "Second profile");
  await other.getByText("Verification incomplete", { exact: true }).waitFor();
  await other.click("#verification-help");
  assert.match(await other.innerText("#verification-tips"), /original app/);
  await other.click("#verification-close");
  await other.getByRole("button", { name: "Check registration", exact: true }).click();
  await other.getByRole("button", { name: "Register device", exact: true }).waitFor();
  assert.equal(await detail.innerText(), "This copy of openPass isn’t registered");
  assert.deepEqual(requests.filter(action => action !== "list"), ["account_register", "account_list"]);
  assert.equal(await other.innerText("#current-state"), "Locked");
  assert.equal(await other.isVisible("#device-unlock"), false);
  assert.equal(await other.isVisible("#passphrase"), false);
  await original.reload();
  await original.getByRole("button", { name: "Verify device", exact: true }).click();
  await original.waitForSelector(green);
  assert.deepEqual(await original.locator("#account-device-list li strong").allTextContents(), ["Original (this phone)"]);
  assert.equal(await original.innerText("#current-state"), "Locked");
  await original.click("#choose-vault");
  await original.waitForSelector("#passphrase");
  assert.equal(await original.isVisible("#device-unlock"), false);
  await original.fill("#passphrase", fixture.secret);
  await original.click("#unlock");
  await checkSavedLogin(original, fixture.password);
  await fixture.outage?.verifyLookup(original);
  assert.deepEqual(fixture.failures, []);
}

test("Android account inventory hides stale controls after a failed refresh and discards late results", { timeout: 60_000 }, async t => {
  const fixture = await deviceFixture(t, false);
  const phone = await openAccountProfile(fixture);
  await registerProfile(phone, "Main phone");
  await phone.waitForSelector("#verification[data-tone=good]");
  const openAccount = async () => {
    await phone.click("#account-button");
    await phone.click("#profile-button");
  };
  const endpoint = "**/v1/trusted-devices/account_list";
  const close = phone.getByRole("button", { name: "Close account" });
  const action = phone.getByRole("button", { name: "Remove from account" });
  await phone.route(endpoint, route => route.fulfill({ status: 503, json: {} }), { times: 1 });
  await openAccount();
  await phone.getByText(/Could not load devices/).waitFor();
  assert.equal(await action.count(), 0);
  await close.click();

  // An earlier list read must not supersede an inventory from a later opening.
  const { promise: paused, resolve } = Promise.withResolvers();
  await phone.route(endpoint, route => resolve(route), { times: 1 });
  await openAccount();
  await phone.getByText("Checking account devices…", { exact: true }).waitFor();
  const earlier = await paused;
  assert.equal(await action.count(), 0);
  await close.click();
  await openAccount();
  await action.waitFor();
  const received = phone.waitForResponse(response => response.status() === 503 &&
    response.url().endsWith("/v1/trusted-devices/account_list"));
  await earlier.fulfill({ status: 503, json: {} });
  await received;
  await phone.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  assert.equal(await action.count(), 1);
  assert.deepEqual(await phone.locator("#account-device-list li strong").allTextContents(), ["Main phone (this phone)"]);
  await close.click();
  assert.equal(await phone.innerText("#current-state"), "Locked");
  assert.equal(await phone.isVisible("#device-unlock"), false);
  assert.deepEqual(fixture.failures, []);
});

async function signBackInLocked(phone) {
  await phone.waitForSelector("#sign-in-link");
  assert.equal(await sessionStatus(phone), 401);
  await redeemToLockedHome(phone);
}

async function redeemToLockedHome(phone) {
  const [redeemed] = await Promise.all([
    phone.waitForResponse("**/auth/android/redeem"),
    phone.click("#sign-in-link"),
  ]);
  assert.equal(redeemed.status(), 200);
  await phone.waitForSelector("#home-heading");
  assert.equal(await phone.innerText("#current-state"), "Locked");
  assert.equal(await phone.isVisible("#unlocked"), false);
  assert.equal(await phone.isVisible("#device-unlock"), false);
}

async function verifyRegisteredAccount(phone, label) {
  await phone.waitForSelector("#home-heading");
  assert.equal(await phone.innerText("#current-state"), "Locked");
  assert.equal(await phone.isVisible("#passphrase"), false);
  const verify = phone.getByRole("button", { name: "Verify device", exact: true });
  await verify.waitFor();
  assert.equal(await phone.isVisible("#verification[data-tone=good]"), false);
  await verify.click();
  await phone.waitForSelector("#verification[data-tone=good]");
  assert.ok((await phone.locator("#account-device-list li strong").allTextContents()).includes(label + " (this phone)"));
  await phone.click("#choose-vault");
  await phone.waitForSelector("#ask-device");
  assert.equal(await phone.isVisible("#device-unlock"), false);
}

async function unlockAfterReplacement(phone, former, next) {
  await phone.fill("#passphrase", former);
  await phone.click("#unlock");
  await phone.waitForSelector('#passphrase[aria-invalid="true"]');
  assert.equal(await phone.locator("#items button, #protected-fields dd").count(), 0);
  await phone.fill("#passphrase", next);
  await phone.click("#unlock");
  await phone.click("#device-settings summary");
  assert.deepEqual(await deviceInventory(phone), []);
}

async function allowThisPhone(phone, activate = selector => phone.click(selector)) {
  const toggle = phone.getByRole("switch", { name: "Allow this phone to unlock Personal" });
  await phone.waitForSelector('#personal-switch:enabled[aria-checked="false"]');
  assert.equal(await phone.isVisible("#add-device"), false);
  await activate("#personal-switch");
  await phone.waitForSelector('#personal-switch:enabled[aria-checked="true"]');
  assert.ok(await toggle.isVisible());
  assert.equal(await phone.isVisible("#device-request"), false);
  assert.equal(await phone.inputValue("#this-device-passphrase"), "");
}

async function grantAndLockPersonal(phone) {
  await allowThisPhone(phone);
  const grants = await deviceInventory(phone);
  assert.equal(grants.length, 1);
  assert.ok(grants[0].linked && grants[0].eligible);
  await phone.click("#lock");
  await phone.click("#choose-vault");
  await phone.waitForSelector("#device-unlock");
  return grants[0].id;
}

function vaultSnapshot(directory) {
  const db = new DatabaseSync(join(directory, "vault.sqlite"), { readOnly: true });
  try {
    const rows = db.prepare("SELECT vault, item, version, envelope FROM revisions").all();
    assert.equal(rows.length, 1);
    assert.equal(rows[0].version, 1);
    assert.ok(rows[0].envelope);
    const keys = db.prepare("SELECT key FROM vaults").all();
    assert.equal(keys.length, 1);
    const digest = values => createHash("sha256").update(JSON.stringify(values)).digest("hex");
    return { login: digest(rows), key: digest(keys) };
  } finally {
    db.close();
  }
}

async function prepareRollback(fixture) {
  const { newPage, origin, secret, password, outage, restart, database } = fixture;
  const { login } = vaultSnapshot(database);
  const { phone: legacy } = await signInPhone(newPage, origin, { provider: "Work" });
  await legacy.fill("#passphrase", secret);
  await legacy.click("#unlock");
  const recovery = await saveRecoveryCode(legacy, secret);
  await enrollAndVerify(legacy, "Work phone", secret, password, outage);
  const original = vaultSnapshot(database);
  assert.equal(original.login, login);
  await restart("original");
  assert.equal(await sessionStatus(legacy), 401);
  assert.equal(await returnThroughWork(legacy), true);
  await legacy.click("#device-unlock");
  await checkSavedLogin(legacy, password);
  await outage?.verifyLookup(legacy);
  await legacy.click("#lock");
  return { original, legacy, recovery };
}

async function linkRollbackPhone(fixture, decision) {
  const { secret, password, outage } = fixture;
  const phone = await openAccountProfile(fixture, { provider: "Work" });
  await phone.getByText("Device not registered", { exact: true }).waitFor();
  await registerProfile(phone, "Account phone");
  await phone.waitForSelector("#verification[data-tone=good]");
  await phone.click("#choose-vault");
  await openDeviceSettings(phone, secret);
  await allowThisPhone(phone);
  const grants = await deviceInventory(phone);
  assert.equal(grants.length, 2);
  const approved = grants.find(item => item.linked);
  assert.ok(approved?.eligible);
  await phone.click("#lock");
  await phone.click("#choose-vault");
  await phone.click("#device-unlock");
  await checkSavedLogin(phone, password);
  await outage?.verifyLookup(phone);
  await phone.click("#lock");
  if (decision === "revoke") {
    await phone.click("#account-button");
    await phone.click("#profile-button");
    await phone.getByRole("button", { name: "Remove from account" }).click();
    await phone.click("#remove-account-device");
    await phone.waitForSelector("#sign-in-link");
    assert.equal(await sessionStatus(phone), 401);
  }
  return { phone, approved };
}

async function checkPinnedService(fixture, previous, decision, { legacy, recovery, phone, approved }) {
  const { restart, secret, password, outage } = fixture;
  await restart("original", undefined, previous);
  assert.equal(await sessionStatus(phone), 401);
  const oldView = await signInAndListDevices(phone);
  const revoked = decision === "revoke";
  assert.equal(oldView.length, revoked ? 1 : 2);
  assert.equal(oldView.find(d => d.id === approved.id)?.eligible, revoked ? undefined : false);
  assert.equal(oldView.find(d => d.label === "Work phone")?.eligible, true);
  await phone.waitForSelector("#passphrase");
  assert.equal(await phone.isVisible("#device-unlock"), false);
  await signInAndListDevices(legacy);
  await legacy.click("#device-unlock");
  await checkSavedLogin(legacy, password);
  await outage?.verifyLookup(legacy);
  await legacy.click("#lock");
  const current = decision === "recover" ? await recoverOnReplacement(phone, recovery, secret) : secret;
  await openDeviceSettings(phone, current);
  if (decision === "remove") {
    await phone.getByRole("button", { name: "Remove Account phone", exact: true }).click();
    await phone.click("#remove-confirm");
    await phone.getByText(/Device removed/).waitFor();
  }
  await checkSavedLogin(phone, password);
  await outage?.verifyLookup(phone);
  await phone.click("#lock");
  return current;
}

async function checkAfterRollback(fixture, decision, { phone, approved }, current, grantCount) {
  const { restart, password, outage } = fixture;
  await restart("original");
  assert.equal(await sessionStatus(phone), 401);
  const returned = await signInAndListDevices(phone);
  assert.equal(returned.length, grantCount ?? { retain: 2, remove: 1, recover: 0, revoke: 1 }[decision]);
  assert.equal(returned.some(d => d.id === approved.id), decision === "retain");
  assert.ok(!returned.some(d => d.linked && d.eligible));
  if (decision === "revoke") {
    await phone.getByText("Device not registered", { exact: true }).waitFor();
    await registerProfile(phone, "Replacement account phone");
  } else {
    await phone.getByRole("button", { name: "Verify device", exact: true }).click();
  }
  await phone.waitForSelector("#verification[data-tone=good]");
  assert.equal(await phone.innerText("#current-state"), "Locked");
  await phone.click("#choose-vault");
  if (decision === "retain") await phone.click("#device-unlock");
  else {
    await phone.waitForSelector("#ask-device");
    assert.equal(await phone.isVisible("#device-unlock"), false);
    await phone.fill("#passphrase", current);
    await phone.click("#unlock");
  }
  await checkSavedLogin(phone, password);
  await outage?.verifyLookup(phone);
}

async function proposeKitOnUpgrade(fixture, phone, original) {
  await phone.click("#choose-vault");
  await phone.click("#device-unlock");
  await phone.click("#kit-settings summary");
  await phone.click("#kit-replace");
  const code = await generatePhoneKit(phone);
  assert.deepEqual(vaultSnapshot(fixture.database), original);
  assert.equal(phoneGrantState(fixture.database).count, 2);
  return code;
}

async function replaceKitOnUpgrade(fixture, { phone, approved }, original, activateKit) {
  const code = await proposeKitOnUpgrade(fixture, phone, original);
  if (!activateKit) return { code, approved };
  await phone.click("#kit-activate");
  await phone.getByText(/Emergency kit active.*Verify this phone again/).waitFor();
  await phone.click("#verification-action");
  await phone.waitForSelector("#verification[data-tone=good]");
  await phone.click("#choose-vault");
  await phone.click("#device-unlock");
  await checkSavedLogin(phone, fixture.password);
  await fixture.outage?.verifyLookup(phone);
  await phone.click("#device-settings summary");
  const renewed = await registeredPhone(phone);
  assert.ok(renewed.linked);
  assert.notEqual(renewed.id, approved.id);
  assert.equal(renewed.label, approved.label);
  await phone.click("#lock");
  return { code, approved: renewed };
}

async function inspectKitOnPin(fixture, previous, phone, before, activated) {
  const { restart, secret, password, outage, database } = fixture;
  const expected = vaultSnapshot(database);
  assert.equal(expected.login, before.original.login);
  assert.equal(expected.key !== before.original.key, activated);
  await restart("original", undefined, previous);
  assert.equal(await sessionStatus(phone), 401);
  await signInAndListDevices(before.legacy);
  await before.legacy.waitForSelector(activated ? "#ask-device" : "#device-unlock");
  assert.equal(await before.legacy.isVisible("#device-unlock"), !activated);
  const devices = await signInAndListDevices(phone);
  assert.equal(devices.length, activated ? 1 : 2);
  const approved = devices.find(d => d.label === "Account phone");
  assert.equal(approved?.eligible, false);
  assert.equal(devices.find(d => d.label === "Work phone")?.eligible, activated ? undefined : true);
  await phone.waitForSelector("#passphrase");
  assert.equal(await phone.isVisible("#device-unlock"), false);
  await openDeviceSettings(phone, secret);
  assert.equal(await phone.innerText("#kit-badge"), "Active");
  await checkSavedLogin(phone, password);
  await outage?.verifyLookup(phone);
  await phone.click("#lock");
  assert.deepEqual(vaultSnapshot(database), expected);
  return { approved, expected };
}

async function checkKitOnPin(fixture, previous, decision, phone, before, proposed) {
  const { secret, password, outage, database } = fixture;
  const activated = decision !== "interrupted";
  const { approved, expected } = await inspectKitOnPin(fixture, previous, phone, before, activated);
  assert.equal(approved.id, proposed.approved.id);
  if (decision === "retain") return secret;
  // Only the confirmed kit can recover the vault, even on the older service.
  const valid = activated ? proposed.code : before.recovery;
  const rejected = activated ? before.recovery : proposed.code;
  const next = await recoverOnReplacement(phone, valid, secret, rejected);
  assert.equal(await sessionStatus(before.legacy), 401);
  await openDeviceSettings(phone, next);
  assert.equal(await phone.innerText("#kit-badge"), "Not set up");
  assert.deepEqual(await deviceInventory(phone), []);
  await checkSavedLogin(phone, password);
  await outage?.verifyLookup(phone);
  await phone.click("#lock");
  assert.equal(vaultSnapshot(database).login, expected.login);
  return next;
}

// A rollback uses the pinned server and its own web assets, never a new
// implementation pretending to be the old one. Only use disposable data.
if (process.env.OPENPASS_TEST_ROLLBACK_ROOT) {
  const modulePath = join(process.env.OPENPASS_TEST_ROLLBACK_ROOT, "src/human-vault/server.ts");
  const { createVaultServer: previous } = await import(pathToFileURL(modulePath).href);
  assert.notEqual(previous, createVaultServer);
  for (const offline of [false, true]) {
    for (const decision of ["retain", "recover", "interrupted"]) {
      test("Android kit rollback " + decision + " with openWallet " +
        (offline ? "unreachable" : "absent"), { timeout: 110_000 }, async t => {
        const fixture = await deviceFixture(t, offline, { configured: true, initialServer: previous });
        const before = await prepareRollback(fixture);
        const linked = await linkRollbackPhone(fixture, "retain");
        const proposed = await replaceKitOnUpgrade(fixture, linked, before.original, decision !== "interrupted");
        const current = await checkKitOnPin(fixture, previous, decision, linked.phone, before, proposed);
        const retained = decision === "retain";
        const rolledBack = vaultSnapshot(fixture.database);
        await checkAfterRollback(fixture, retained ? "retain" : "recover",
          { phone: linked.phone, approved: proposed.approved }, current, retained ? 1 : 0);
        assert.equal(await linked.phone.innerText("#kit-badge"), retained ? "Active" : "Not set up");
        assert.deepEqual(vaultSnapshot(fixture.database), rolledBack);
        assert.deepEqual(fixture.failures, []);
      });
    }
    for (const commit of [false, true]) {
      const timing = commit ? "after" : "before";
      test("Android kit rollback on lost reply " + timing + " commit with openWallet " +
        (offline ? "unreachable" : "absent"), { timeout: 110_000 }, async t => {
        const fixture = await deviceFixture(t, offline, { configured: true, initialServer: previous });
        const before = await prepareRollback(fixture);
        const linked = await linkRollbackPhone(fixture, "retain");
        const { phone } = linked;
        const proposal = await proposeKitOnUpgrade(fixture, phone, before.original);
        await phone.waitForSelector("#kit-active-id");
        const prior = await phone.innerText("#kit-active-id");
        const proposed = "Active kit ID: " + await proposedKitId(phone);
        assert.match(prior, /^Active kit ID: /);
        assert.notEqual(prior, proposed);
        await loseActivationReply(phone, true, commit);

        // The previous release only reports “Active”. Switch back before
        // selecting a saved copy, without retrying the uncertain activation.
        const { approved, expected } = await inspectKitOnPin(fixture, previous, phone, before, commit);
        assert.equal(approved.id !== linked.approved.id, commit);
        await checkAfterRollback(fixture, "retain", { phone, approved }, fixture.secret, commit ? 1 : 2);
        await phone.click("#kit-settings summary");
        await phone.waitForSelector("#kit-active-id");
        assert.equal(await phone.innerText("#kit-active-id"), commit ? proposed : prior);
        assert.equal(await phone.isVisible("#kit-activate"), false);
        assert.deepEqual(vaultSnapshot(fixture.database), expected);
        await checkKitRecovery(phone, fixture, commit ? proposal : before.recovery, before.original.login);
      });
    }
    for (const decision of ["retain", "remove", "recover", "revoke"]) {
      test("Android account rollback " + decision + " with openWallet " +
        (offline ? "unreachable" : "absent"), { timeout: 110_000 }, async t => {
        const fixture = await deviceFixture(t, offline, { configured: true, initialServer: previous });
        const before = await prepareRollback(fixture);
        const linked = await linkRollbackPhone(fixture, decision);
        assert.deepEqual(vaultSnapshot(fixture.database), before.original);
        const current = await checkPinnedService(fixture, previous, decision, { ...before, ...linked });
        const rolledBack = vaultSnapshot(fixture.database);
        assert.equal(rolledBack.login, before.original.login);
        assert.equal(rolledBack.key === before.original.key, decision !== "recover");
        await checkAfterRollback(fixture, decision, linked, current);
        assert.deepEqual(vaultSnapshot(fixture.database), rolledBack);
        assert.deepEqual(fixture.failures, []);
      });
    }
  }
}

async function requestPersonalFromPhone(phone, label) {
  await phone.click("#choose-vault");
  await phone.click("#ask-device");
  assert.equal(await phone.inputValue("#device-label"), label);
  assert.equal(await phone.isEditable("#device-label"), false);
  await phone.click("#device-enroll button");
  await phone.waitForSelector("#pair-code");
  return phone.innerText("#pair-code");
}

async function removeFromAccount(owner, label) {
  await owner.click("#account-button");
  await owner.click("#profile-button");
  const row = owner.locator("#account-device-list li").filter({ hasText: label });
  await row.getByRole("button", { name: "Remove from account" }).click();
  await owner.click("#remove-account-device");
  await row.waitFor({ state: "detached" });
  await owner.waitForSelector("#verification[data-tone=good]");
}

async function signInWithoutOpeningPersonal(phone) {
  await phone.click("#account-button");
  await phone.click("#sign-out");
  await signBackInLocked(phone);
  await phone.getByRole("button", { name: "Verify device", exact: true }).click();
  await phone.waitForSelector("#verification[data-tone=good]");
  assert.equal(await phone.innerText("#current-state"), "Locked");
  assert.equal(await phone.isVisible("#personal-entry"), false);
}

async function expectAccountSessionEnded(peer) {
  const [response] = await Promise.all([
    peer.waitForResponse("**/v1/trusted-devices/account_check"),
    peer.clock.fastForward(15_100),
  ]);
  assert.equal(response.status(), 401);
  await peer.waitForSelector("#sign-in-link");
  assert.equal(await peer.isVisible("#verification"), false);
  assert.equal(await peer.isVisible("#device-unlock"), false);
  assert.equal(await peer.textContent("#pair-code"), "");
  assert.equal(await peer.textContent("#account-name"), "");
  assert.equal(await peer.locator("#account-device-list li, #items button, #protected-fields dd").count(), 0);
}

async function registerLockedKeeper(fixture) {
  const phone = await openAccountProfile(fixture, { provider: "Primary sign-in" });
  await registerProfile(phone, "Keeper");
  await phone.waitForSelector("#verification[data-tone=good]");
  return phone;
}

async function preparePeerReview(fixture, phase) {
  const { owner, secret } = fixture;
  const peer = await openAccountProfile(fixture, { provider: "Primary sign-in" });
  await peer.clock.install();
  await registerProfile(peer, "Other phone");
  await peer.waitForSelector("#verification[data-tone=good]");
  const code = await requestPersonalFromPhone(peer, "Other phone");
  await openDeviceSettings(owner, secret);
  await reviewPhone(owner, secret, code, "Other phone");
  if (phase === "approved") {
    await owner.click("#approve-pair button");
    await owner.getByText("Device approved. Local verification is required each time you unlock.").waitFor();
    await peer.click("#pair-check");
    await peer.waitForSelector("#device-unlock");
    await signInWithoutOpeningPersonal(peer);
    const grants = await deviceInventory(owner);
    assert.equal(grants.length, 1);
    assert.ok(grants[0].linked && grants[0].used === null);
  }
  return peer;
}

async function checkPersonalUnchanged(fixture, peer, baseline) {
  const { owner, secret, password, outage, database, failures } = fixture;
  assert.deepEqual(await deviceInventory(owner), []);
  await checkSavedLogin(owner, password);
  await outage?.verifyLookup(owner);
  await peer.waitForSelector("#passphrase");
  assert.equal(await peer.isVisible("#device-unlock"), false);
  await peer.fill("#passphrase", secret);
  await peer.click("#unlock");
  await checkSavedLogin(peer, password);
  await outage?.verifyLookup(peer);
  assert.deepEqual(vaultSnapshot(database), baseline);
  assert.deepEqual(failures, []);
}

for (const offline of [false, true]) {
  test("Android account stays registered when Personal access ends after fresh verification with openWallet " +
    (offline ? "unreachable" : "absent"), { timeout: 75_000 }, async t => {
    const fixture = await deviceFixture(t, offline, { configured: true });
    const { owner, database } = fixture;
    const baseline = vaultSnapshot(database);
    const keeper = await registerLockedKeeper(fixture);
    const peer = await preparePeerReview(fixture, "approved");
    await owner.getByRole("button", { name: "Remove Other phone", exact: true }).click();
    await owner.click("#remove-confirm");
    await owner.getByText(/Device removed/).waitFor();
    await expectAccountSessionEnded(peer);
    const [surviving] = await Promise.all([
      keeper.waitForResponse("**/v1/trusted-devices/account_check"),
      keeper.getByRole("button", { name: "Reverify", exact: true }).click(),
    ]);
    assert.equal(surviving.status(), 200);
    assert.equal(await keeper.innerText("#current-state"), "Locked");
    await signBackInLocked(peer);
    await verifyRegisteredAccount(peer, "Other phone");
    await checkPersonalUnchanged(fixture, peer, baseline);
  });

  // The removing phone never opens Personal. A desktop may already be
  // reviewing the other phone's request when its registration is removed.
  for (const phase of ["pending", "approved"]) {
    test("Android account removal while Personal stays locked and a grant is " + phase +
      " with openWallet " + (offline ? "unreachable" : "absent"), { timeout: 75_000 }, async t => {
      const fixture = await deviceFixture(t, offline, { configured: true });
      const { owner, database } = fixture;
      const baseline = vaultSnapshot(database);
      const keeper = await registerLockedKeeper(fixture);
      const peer = await preparePeerReview(fixture, phase);
      await removeFromAccount(keeper, "Other phone");
      await expectAccountSessionEnded(peer);
      assert.equal(await keeper.innerText("#current-state"), "Locked");
      assert.equal(await sessionStatus(keeper), 200);
      assert.deepEqual(await keeper.locator("#account-device-list li strong").allTextContents(), ["Keeper (this phone)"]);
      if (phase === "pending") {
        const [denial] = await Promise.all([
          owner.waitForResponse("**/v1/trusted-devices/approve"),
          owner.click("#approve-pair button"),
        ]);
        assert.equal(denial.status(), 403);
        await owner.getByText(/This request is no longer available/).waitFor();
        await expectClosedReview(owner);
      }
      await signBackInLocked(peer);
      await peer.getByRole("button", { name: "Register device", exact: true }).waitFor();
      assert.equal(await peer.isVisible("#verification[data-tone=good]"), false);
      await peer.click("#choose-vault");
      await checkPersonalUnchanged(fixture, peer, baseline);
    });
  }
}

async function registerAndGrantPersonal(phone, secret, label) {
  await registerProfile(phone, label);
  await phone.waitForSelector("#verification[data-tone=good]");
  await phone.click("#choose-vault");
  await openDeviceSettings(phone, secret);
  return grantAndLockPersonal(phone);
}

async function checkLateLockResponse(fixture, failed, delayed) {
  const { owner, secret, outage, password } = fixture;
  const phone = await openAccountProfile(fixture, { provider: "Primary sign-in" });
  await phone.clock.install();
  await openDeviceSettings(owner, secret);
  await registerAndGrantPersonal(phone, secret, "Linked phone");
  await phone.click("#device-unlock");
  await checkSavedLogin(phone, password);
  await outage?.verifyLookup(phone);
  const before = await deviceInventory(owner);
  const snapshot = vaultSnapshot(fixture.database);

  // During manual lock either check can fail before the other one returns.
  await phone.route("**/v1/trusted-devices/" + failed,
    route => route.fulfill({ status: 503, json: {} }), { times: 1 });
  await holdAccessCheck(phone, "lock", 1, delayed);
  const error = phone.locator("#verification[data-tone=bad]");
  await error.getByText("Can’t reach openPass", { exact: true }).waitFor();
  const checks = [];
  const record = request => {
    if (request.url().endsWith("/trusted-devices/" + delayed)) checks.push(request.method());
  };
  phone.on("request", record);
  await releaseAccessCheck(phone);
  await phone.click("#choose-vault");
  await phone.clock.fastForward(15_100);
  phone.off("request", record);
  assert.deepEqual(checks, []);
  assert.equal(await error.isVisible(), true);
  await phone.waitForSelector("#passphrase");
  assert.equal(await phone.isVisible("#device-unlock"), false);
  assert.equal(await phone.locator("#items button, #protected-fields dd").count(), 0);
  assert.equal(await phone.innerText("#current-state"), "Locked");
  assert.deepEqual(await deviceInventory(owner), before);
  assert.deepEqual(vaultSnapshot(fixture.database), snapshot);

  await error.getByRole("button", { name: "Check registration" }).click();
  await phone.getByRole("button", { name: "Verify device", exact: true }).click();
  await phone.waitForSelector("#verification[data-tone=good]");
  await phone.waitForSelector("#device-unlock");
  assert.equal(await phone.isVisible("#unlocked"), false);
  await phone.click("#device-unlock");
  await checkSavedLogin(phone, password);
  await outage?.verifyLookup(phone);
  assert.deepEqual(fixture.failures, []);
}

for (const [failed, delayed] of [["account_check", "check"], ["check", "account_check"]]) {
  test("Android account and Personal lock rejects a late " + delayed + " after " + failed + " fails",
    { timeout: 60_000 }, async t => {
      const fixture = await deviceFixture(t, true, { configured: true });
      await checkLateLockResponse(fixture, failed, delayed);
    });
}

async function checkDirectoryLock(phone, fixture, { idle, linked }) {
  const { database, owner } = fixture;
  const before = await deviceInventory(owner);
  assert.equal(before.length, linked ? 1 : 0);
  if (linked) assert.ok(before[0].linked && Number.isSafeInteger(before[0].used));
  const snapshot = vaultSnapshot(database);
  const actions = [];
  const record = request => {
    const path = new URL(request.url()).pathname;
    if (path.startsWith("/v1/trusted-devices/")) actions.push(path.split("/").pop());
  };
  phone.on("request", record);
  const check = () => phone.waitForResponse("**/v1/trusted-devices/account_check", { timeout: 5000 });
  const [initial] = await Promise.all([check(), idle ? phone.clock.fastForward(301_000) : phone.click("#lock")]);
  assert.equal(initial.status(), 200);
  const message = idle ? "Vault locked after inactivity." : "Vault locked.";
  await phone.getByText(message, { exact: true }).waitFor({ timeout: 5000 });
  await assertVerifiedLock(phone, "#home-heading");
  assert.equal(await phone.isVisible("#personal-entry"), false);
  assert.equal(await phone.inputValue("#passphrase"), "");
  assert.equal(await phone.evaluate(() => document.activeElement.id), "choose-vault");

  const responses = [check()];
  if (linked) responses.push(phone.waitForResponse("**/v1/trusted-devices/check", { timeout: 5000 }));
  const [polls] = await Promise.all([Promise.all(responses), phone.clock.fastForward(15_100)]);
  for (const response of polls) assert.equal(response.status(), 200);
  await assertVerifiedLock(phone, "#home-heading");
  assert.ok(actions.every(action => ["list", "check", "account_check"].includes(action)), actions.join(", "));
  assert.deepEqual(await deviceInventory(owner), before);
  assert.deepEqual(vaultSnapshot(database), snapshot);

  await phone.click("#choose-vault");
  await phone.waitForSelector("#passphrase");
  if (linked) await phone.waitForSelector("#device-unlock");
  else assert.equal(await phone.isVisible("#device-unlock"), false);
  assert.equal(await phone.isVisible("#unlocked"), false);
  assert.equal(actions.includes("unlock"), false);
  phone.off("request", record);
}

async function verifyDirectoryLocks(fixture, linked) {
  const { owner, secret, password, outage } = fixture;
  const phone = await openAccountProfile(fixture, { provider: "Primary sign-in", authTab: true });
  await phone.clock.install();
  await openDeviceSettings(owner, secret);
  if (linked) {
    await registerAndGrantPersonal(phone, secret, "Linked phone");
  } else {
    await registerProfile(phone, "Account only");
    await phone.waitForSelector("#verification[data-tone=good]");
    await phone.click("#choose-vault");
  }

  async function reopen() {
    if (linked) {
      const [finish] = await Promise.all([
        phone.waitForResponse("**/v1/trusted-devices/finish"),
        phone.click("#device-unlock"),
      ]);
      assert.equal(finish.status(), 200);
    } else {
      await phone.fill("#passphrase", secret);
      await phone.click("#unlock");
    }
    await checkSavedLogin(phone, password);
    await outage?.verifyLookup(phone);
  }
  await reopen();
  for (const idle of [false, true]) {
    await checkDirectoryLock(phone, fixture, { idle, linked });
    await reopen();
  }
  assert.deepEqual(fixture.failures, []);
}

for (const offline of [false, true]) {
  for (const linked of [false, true]) {
    test("Android account verification survives manual and idle locks in My vaults with " +
      (linked ? "Personal approval" : "passphrase only") + " and openWallet " +
      (offline ? "unreachable" : "absent"), { timeout: 75_000 }, async t => {
      const fixture = await deviceFixture(t, offline, { configured: true });
      await verifyDirectoryLocks(fixture, linked);
    });
  }
}

for (const offline of [false, true]) {
  test("Android account and Personal recheck errors remain visible after lock with openWallet " +
    (offline ? "unreachable" : "absent"), { timeout: 75_000 }, async t => {
    const fixture = await deviceFixture(t, offline);
    const phone = await openAccountProfile(fixture);
    await phone.clock.install();
    await registerAndGrantPersonal(phone, fixture.secret, "Online phone");
    const finishes = [];
    phone.on("request", request => {
      if (request.url().endsWith("/trusted-devices/finish")) finishes.push(request.method());
    });
    for (const action of ["account_check", "check"]) {
      await phone.click("#device-unlock");
      await checkSavedLogin(phone, fixture.password);
      await fixture.outage?.verifyLookup(phone);
      const count = finishes.length;
      const path = "**/v1/trusted-devices/" + action;
      await phone.route(path, route => route.fulfill({ status: 503, json: {} }), { times: 1 });
      const failed = phone.waitForResponse(path);
      if (action === "check") await phone.clock.fastForward(15_100);
      else await phone.getByRole("button", { name: "Reverify" }).click();
      assert.equal((await failed).status(), 503);
      await phone.waitForSelector("#home-heading");
      assert.equal(await phone.innerText("#current-state"), "Locked");
      assert.equal(await phone.locator("#items button, #protected-fields dd").count(), 0);
      const bar = phone.locator("#verification");
      await bar.getByText("Can’t reach openPass", { exact: true }).waitFor();
      await phone.click("#verification-help");
      await phone.getByRole("dialog", { name: "Can’t reach openPass" }).getByText(/could not contact the server/).waitFor();
      await phone.click("#verification-close");
      await bar.getByRole("button", { name: "Check registration" }).click();
      await bar.getByRole("button", { name: "Verify device", exact: true }).click();
      await phone.waitForSelector("#verification[data-tone=good]");
      assert.equal(await phone.innerText("#current-state"), "Locked");
      await phone.click("#choose-vault");
      await phone.waitForSelector("#device-unlock");
      assert.equal(finishes.length, count);
    }
    assert.deepEqual(finishes, ["POST", "POST"]);
    assert.deepEqual(fixture.failures, []);
  });

  test("Android primary fallback cannot inherit a Work unlock grant with openWallet " +
    (offline ? "unreachable" : "absent"), { timeout: 60_000 }, async t => {
    const { newPage, origin, secret, password, outage, restart, failures } = await deviceFixture(t, offline, { configured: true });
    const phonePage = await newPage({ hasTouch: true });
    await simulateAccountPhone(phonePage);
    const { phone, useAuthTab } = await signInPhone(newPage, origin, { phonePage, directoryFirst: true, provider: "Work" });
    const grant = await registerAndGrantPersonal(phone, secret, "Work registration");

    // Keep the same phone keys, account and vault. Only the provider changes.
    await restart("original");
    useAuthTab("/auth/callback", "Primary sign-in");
    const grants = await signInAndListDevices(phone);
    assert.deepEqual(grants.map(({ id, linked, eligible }) => [id, linked, eligible]), [[grant, true, false]]);
    await phone.getByText("Device not registered", { exact: true }).waitFor();
    await phone.click("#choose-vault");
    await phone.waitForSelector("#passphrase");
    assert.equal(await phone.isVisible("#device-unlock"), false);
    assert.equal(await phone.locator("#items button, #protected-fields dd").count(), 0);
    await phone.fill("#passphrase", secret);
    await phone.click("#unlock");
    await checkSavedLogin(phone, password);
    await outage?.verifyLookup(phone);
    assert.deepEqual(failures, []);
  });

  test("Android account registration stays bound to the SSO subject with openWallet " +
    (offline ? "unreachable" : "absent"), { timeout: 75_000 }, async t => {
    const fixture = await deviceFixture(t, offline, { configured: true });
    const { secret, password, outage, restart, work } = fixture;
    const phone = await openAccountProfile(fixture, { provider: "Work" });
    const grant = await registerAndGrantPersonal(phone, secret, "Work registration");
    await restart("original");
    assert.equal(await sessionStatus(phone), 401);
    // Even the same phone must verify again in the new session.
    const grants = await signInAndListDevices(phone);
    assert.deepEqual(grants.map(({ id, linked, eligible }) => [id, linked, eligible]), [[grant, true, false]]);
    await phone.getByRole("button", { name: "Verify device", exact: true }).click();
    await phone.waitForSelector("#verification[data-tone=good]");
    assert.equal(await phone.innerText("#current-state"), "Locked");
    await phone.click("#choose-vault");
    await phone.click("#device-unlock");
    await checkSavedLogin(phone, password);
    await outage?.verifyLookup(phone);
    await phone.click("#lock");
    await phone.waitForSelector("#home-heading");

    await restart("replacement");
    work.setClaims({ sub: "replacement", exp: Math.floor(Date.now() / 1000) + 900 });
    assert.equal(await sessionStatus(phone), 401);
    const replacement = await signInAndListDevices(phone);
    assert.deepEqual(replacement.map(({ id, linked, eligible }) => [id, linked, eligible]), [[grant, true, false]]);
    await phone.getByText("Device not registered", { exact: true }).waitFor();
    assert.equal(await phone.locator("#account-device-list li").count(), 0);
    await registerProfile(phone, "Replacement subject");
    await phone.waitForSelector("#verification[data-tone=good]");
    await phone.click("#choose-vault");
    await phone.waitForSelector("#ask-device");
    assert.equal(await phone.isVisible("#device-unlock"), false);
    await openDeviceSettings(phone, secret);
    const after = await deviceInventory(phone);
    assert.deepEqual(after.map(({ id, eligible }) => [id, eligible]), [[grant, false]]);
    await checkSavedLogin(phone, password);
    await outage?.verifyLookup(phone);
    assert.deepEqual(fixture.failures, []);
  });

  test("Android account backup omits the phone and Personal grant with openWallet " +
    (offline ? "unreachable" : "absent"), { timeout: 75_000 }, async t => {
    const fixture = await deviceFixture(t, offline, { configured: true });
    const { database, restart, secret, password, outage } = fixture;
    const phone = await openAccountProfile(fixture, { provider: "Work" });
    const originalGrant = await registerAndGrantPersonal(phone, secret, "Source registration");
    await phone.click("#device-unlock");
    await checkSavedLogin(phone, password);
    await outage?.verifyLookup(phone);
    const restored = await restoreWithoutDeviceTrust(database, secret, password, { linked: true });
    await phone.click("#lock");
    await phone.click("#choose-vault");
    await phone.click("#device-unlock");
    await checkSavedLogin(phone, password);
    await outage?.verifyLookup(phone);
    await phone.click("#lock");
    await phone.waitForSelector("#home-heading");

    // Keep the original phone, issuer and local keys. Only the service storage changes.
    await restart("original", restored);
    assert.equal(await sessionStatus(phone), 401);
    assert.deepEqual(await signInAndListDevices(phone, { restored: true }), []);
    await phone.getByText("Device not registered", { exact: true }).waitFor();
    assert.equal(await phone.locator("#account-device-list li").count(), 0);
    assert.equal(await phone.locator("#items button, #protected-fields dd").count(), 0);
    await registerProfile(phone, "Restored registration");
    await phone.waitForSelector("#verification[data-tone=good]");
    await phone.click("#choose-vault");
    await phone.waitForSelector("#ask-device");
    assert.equal(await phone.isVisible("#device-unlock"), false);
    await openDeviceSettings(phone, secret);
    assert.deepEqual(await deviceInventory(phone), []);
    assert.notEqual(await grantAndLockPersonal(phone), originalGrant);
    await phone.click("#device-unlock");
    await checkSavedLogin(phone, password);
    await outage?.verifyLookup(phone);
    assert.deepEqual(fixture.failures, []);
  });

  test("Android account on unsupported hardware keeps Personal usable with openWallet " +
    (offline ? "unreachable" : "absent"), { timeout: 55_000 }, async t => {
    const fixture = await deviceFixture(t, offline);
    const phone = await openAccountProfile(fixture, { missingHardware: true });
    const detail = phone.locator("#verification-detail");
    await phone.waitForSelector("#verification[data-tone=bad]");
    assert.equal(await detail.innerText(), "Device unlock unavailable");
    assert.equal(await phone.isVisible("#verification-action"), false);
    await phone.click("#verification-help");
    assert.match(await phone.innerText("#verification-explanation"), /secure hardware/);
    assert.match(await phone.innerText("#verification-tips"), /vault passphrase/);
    await phone.click("#verification-close");
    await phone.click("#choose-vault");
    await phone.locator("#device-hint").filter({ hasText: /secure hardware.*vault passphrase/i }).waitFor();
    assert.equal(await phone.isVisible("#ask-device"), false);
    assert.equal(await phone.isVisible("#device-unlock"), false);
    await phone.fill("#passphrase", fixture.secret);
    await phone.click("#unlock");
    await checkSavedLogin(phone, fixture.password);
    await fixture.outage?.verifyLookup(phone);
    await phone.click("#device-settings summary");
    assert.deepEqual(await deviceInventory(phone), []);
    assert.equal(await phone.isVisible("#add-device"), false);
    await phone.click("#lock");
    await phone.waitForSelector("#verification[data-tone=bad]");
    assert.equal(await detail.innerText(), "Device unlock unavailable");
    assert.equal(await phone.innerText("#current-state"), "Locked");
    assert.deepEqual(fixture.failures, []);
  });

  test("Android account registration before creating Personal with openWallet " +
    (offline ? "unreachable" : "absent"), { timeout: 65_000 }, async t => {
    const fixture = await deviceFixture(t, offline, { seedPersonal: false });
    const phone = await openAccountProfile(fixture);
    const writes = [];
    phone.on("request", request => {
      if (request.method() === "PUT" && request.url() === fixture.origin + "/v1/vault") writes.push("create");
    });
    await phone.waitForSelector("#create-personal");
    await registerProfile(phone, "First phone");
    const verified = phone.locator("#verification[data-tone=good]");
    await verified.waitFor();
    assert.equal(await phone.isVisible("#passphrase"), false);
    assert.equal(await phone.isVisible("#current-vault"), false);
    await phone.click("#home-add");
    await phone.click("#add-personal");
    await phone.fill("#passphrase", randomUUID());
    await phone.click("#cancel-setup");
    await phone.waitForSelector("#create-personal");
    assert.equal(await phone.inputValue("#passphrase"), "");
    assert.deepEqual(writes, []);
    assert.ok(await verified.isVisible());

    const { secret, password } = await createPersonalLogin(phone);
    assert.deepEqual(writes, ["create"]);
    assert.ok(await verified.isVisible());
    await phone.click("#device-settings summary");
    assert.deepEqual(await deviceInventory(phone), []);
    await phone.click("#lock");
    await phone.click("#choose-vault");
    await phone.waitForSelector("#ask-device");
    assert.equal(await phone.isVisible("#device-unlock"), false);
    await phone.fill("#passphrase", secret);
    await phone.click("#unlock");
    await phone.click("#device-settings summary");
    await grantAndLockPersonal(phone);
    await phone.click("#device-unlock");
    await checkSavedLogin(phone, password);
    await fixture.outage?.verifyLookup(phone);
    assert.deepEqual(fixture.failures, []);
  });

  test("Android account owner approves and removes another phone during Personal unlock with openWallet " +
    (offline ? "unreachable" : "absent"), { timeout: 80_000 }, async t => {
    const fixture = await deviceFixture(t, offline);
    const owner = await openAccountProfile(fixture);
    await registerProfile(owner, "Owner phone");
    await owner.waitForSelector("#verification[data-tone=good]");
    await owner.click("#choose-vault");
    await owner.fill("#passphrase", fixture.secret);
    await owner.click("#unlock");
    await owner.click("#device-settings summary");
    const first = await grantAndLockPersonal(owner);
    await owner.click("#device-unlock");
    await owner.click("#device-settings summary");

    const peer = await openAccountProfile(fixture);
    await registerProfile(peer, "Other phone");
    await peer.waitForSelector("#verification[data-tone=good]");
    const code = await requestPersonalFromPhone(peer, "Other phone");
    await approve(owner, undefined, code, "Other phone");
    const [approval] = await Promise.all([
      peer.waitForResponse("**/v1/trusted-devices/list"),
      peer.click("#pair-check"),
    ]);
    await peer.waitForSelector("#device-unlock");
    assert.equal(await peer.innerText("#current-state"), "Locked");
    const devices = await deviceInventory(owner);
    assert.equal(devices.length, 2);
    const second = devices.find(device => device.id !== first).id;
    for (const [inventory, eligible] of [[devices, first], [(await approval.json()).devices, second]]) {
      assert.equal(inventory.length, 2);
      assert.ok(inventory.every(device => device.linked));
      assert.deepEqual(inventory.filter(device => device.eligible).map(device => device.id), [eligible]);
    }

    // The owner stayed signed in throughout the other phone's registration.
    await invalidateAfterFinish(peer, () => removeFromAccount(owner, "Other phone"));
    await signBackInLocked(peer);
    await peer.getByRole("button", { name: "Register device", exact: true }).waitFor();
    assert.equal(await peer.isVisible("#device-unlock"), false);
    assert.equal(await sessionStatus(owner), 200);
    assert.deepEqual((await deviceInventory(owner)).map(device => device.id), [first]);
    await owner.click("#lock");
    await owner.click("#choose-vault");
    await owner.click("#device-unlock");
    await checkSavedLogin(owner, fixture.password);
    await fixture.outage?.verifyLookup(owner);
    assert.deepEqual(fixture.failures, []);
  });

  test("Android account passphrase change retires Personal and peer verification with openWallet " +
    (offline ? "unreachable" : "absent"), { timeout: 65_000 }, async t => {
    const fixture = await deviceFixture(t, offline);
    const phone = await openAccountProfile(fixture);
    await registerProfile(phone, "Rotating phone");
    await phone.waitForSelector("#verification[data-tone=good]");
    await phone.click("#choose-vault");
    await phone.fill("#passphrase", fixture.secret);
    await phone.click("#unlock");
    await phone.click("#device-settings summary");
    const oldId = await grantAndLockPersonal(phone);
    await phone.click("#device-unlock");
    await phone.waitForSelector("#unlocked");

    const peer = await openAccountProfile(fixture);
    await registerProfile(peer, "Verified peer");
    await peer.waitForSelector("#verification[data-tone=good]");
    assert.equal(await peer.innerText("#current-state"), "Locked");
    assert.equal(await sessionStatus(peer), 200);
    const next = randomUUID();
    await phone.click("#vault-key-settings summary");
    await phone.fill("#rotation-current", fixture.secret);
    await phone.fill("#rotation-next", next);
    await phone.fill("#rotation-confirmation", next);
    await phone.click("#rotation-form button[type=submit]");
    await phone.getByText("Vault passphrase changed. Unlock with your new passphrase.", { exact: true }).waitFor();
    assert.equal(await sessionStatus(peer), 401);
    await peer.click("#verification-action");
    await peer.waitForSelector("#sign-in-link");
    assert.equal(await peer.isVisible("#verification"), false);
    await verifyRegisteredAccount(phone, "Rotating phone");
    await unlockAfterReplacement(phone, fixture.secret, next);
    const newId = await grantAndLockPersonal(phone);
    assert.notEqual(newId, oldId);
    await phone.click("#device-unlock");
    await checkSavedLogin(phone, fixture.password);
    await fixture.outage?.verifyLookup(phone);
    assert.deepEqual(fixture.failures, []);
  });

  test("Android account recovery retires Personal during unlock and requires fresh approval with openWallet " +
    (offline ? "unreachable" : "absent"), { timeout: 90_000 }, async t => {
    const fixture = await deviceFixture(t, offline);
    const original = await openAccountProfile(fixture);
    await registerProfile(original, "First phone");
    await original.waitForSelector("#verification[data-tone=good]");
    await original.click("#choose-vault");
    await original.fill("#passphrase", fixture.secret);
    await original.click("#unlock");
    const kit = await activatePhoneKit(original, fixture.secret);
    await verifyRegisteredAccount(original, "First phone");
    await original.fill("#passphrase", fixture.secret);
    await original.click("#unlock");
    await original.click("#device-settings summary");
    const firstId = await grantAndLockPersonal(original);

    const replacement = await openAccountProfile(fixture);
    await registerProfile(replacement, "Replacement");
    await replacement.waitForSelector("#verification[data-tone=good]");
    await replacement.click("#choose-vault");
    const next = randomUUID();
    await invalidateAfterFinish(original, () => recoverWithKit(replacement, kit, next));
    assert.equal(await replacement.evaluate(() => document.activeElement.id), "choose-vault");
    assert.equal(await replacement.inputValue("#recovery-code"), "");
    await verifyRegisteredAccount(replacement, "Replacement");
    await replacement.click("#passphrase-help > summary");
    await replacement.waitForSelector("#no-recovery-kit");
    assert.equal(await replacement.isVisible("#recovery-form"), false);
    await unlockAfterReplacement(replacement, fixture.secret, next);
    await checkSavedLogin(replacement, fixture.password);
    await fixture.outage?.verifyLookup(replacement);

    await signBackInLocked(original);
    await verifyRegisteredAccount(original, "First phone");
    await unlockAfterReplacement(original, fixture.secret, next);
    const replacementId = await grantAndLockPersonal(original);
    assert.notEqual(replacementId, firstId);
    await original.click("#device-unlock");
    await checkSavedLogin(original, fixture.password);
    await fixture.outage?.verifyLookup(original);
    assert.deepEqual(fixture.failures, []);
  });
}

for (const offline of [false, true]) {
  test("Android account retains verification eligibility after removing only Personal with openWallet " +
    (offline ? "unreachable" : "absent"), { timeout: 65_000 }, async t => {
    const fixture = await deviceFixture(t, offline);
    const phone = await openAccountProfile(fixture);
    await registerProfile(phone, "Phone registration");
    const verified = phone.locator("#verification[data-tone=good]");
    await verified.waitFor();
    const registration = await phone.locator("#account-device-list li strong").allTextContents();
    assert.deepEqual(registration, ["Phone registration (this phone)"]);
    await phone.click("#choose-vault");
    await phone.fill("#passphrase", fixture.secret);
    await phone.click("#unlock");
    await phone.click("#device-settings summary");
    await allowThisPhone(phone);
    const [grant] = await deviceInventory(phone);
    assert.equal(grant.linked, true);
    assert.equal(grant.eligible, true);
    await phone.click("#lock");
    await phone.click("#choose-vault");
    await phone.click("#device-unlock");
    await checkSavedLogin(phone, fixture.password);
    await fixture.outage?.verifyLookup(phone);

    await phone.click("#device-settings summary");
    await phone.click('#personal-switch:enabled[aria-checked="true"]');
    await signBackInLocked(phone);
    await phone.getByRole("button", { name: "Verify device", exact: true }).click();
    await verified.waitFor();
    assert.deepEqual(await phone.locator("#account-device-list li strong").allTextContents(), registration);
    assert.equal(await phone.innerText("#current-state"), "Locked");
    await phone.click("#choose-vault");
    await phone.waitForSelector("#ask-device");
    assert.equal(await phone.isVisible("#device-unlock"), false);
    await phone.fill("#passphrase", fixture.secret);
    await phone.click("#unlock");
    await phone.click("#device-settings summary");
    assert.deepEqual(await deviceInventory(phone), []);
    await checkSavedLogin(phone, fixture.password);
    await fixture.outage?.verifyLookup(phone);
    assert.deepEqual(fixture.failures, []);
  });
}

test("Android account registration while locked and separate Personal authorization", { timeout: 65_000 }, async t => {
  const fixture = await deviceFixture(t, false);
  const phone = await openAccountProfile(fixture);
  await checkAccountAndPersonal(fixture, phone, selector => phone.click(selector));
});

async function checkAccountAndPersonal(fixture, phone, activate) {
  const { secret } = fixture;
  const operations = [];
  phone.on("request", request => {
    const path = new URL(request.url()).pathname;
    if (path.startsWith("/v1/trusted-devices/")) operations.push(path.split("/").pop());
  });
  const verified = phone.locator("#verification[data-tone=good]");
  await registerProfile(phone, "Account phone");
  await verified.waitFor();
  assert.equal(await phone.innerText("#current-state"), "Locked");
  assert.equal(await phone.isVisible("#personal-entry"), false);
  assert.equal(await phone.isVisible("#passphrase"), false);
  assert.equal(await phone.isVisible("#device-unlock"), false);
  assert.equal(await phone.isVisible("#approve-this-device"), false);
  assert.ok(operations.includes("account_confirm"));
  assert.ok(operations.every(op => op === "list" || op.startsWith("account_")));
  await activate("#verification-action");
  await verified.getByRole("button", { name: "Reverify" }).waitFor();
  await activate("#choose-vault");
  await phone.fill("#passphrase", secret);
  await activate("#unlock");
  await activate("#device-settings summary");
  assert.deepEqual(await deviceInventory(phone), []);
  await allowThisPhone(phone, activate);
  assert.equal(await phone.innerText("#permission-phone"), "Account phone");
  assert.equal(await phone.innerText("#device-list li h2"), "Account phone");
  await phone.waitForSelector("#device-list li");
  assert.ok(operations.includes("authorize"));
  assert.ok(operations.includes("approve"));
  const grants = await deviceInventory(phone);
  assert.equal(grants.length, 1);
  assert.ok(grants[0].linked && grants[0].eligible && grants[0].used === null);
  await activate("#lock");
  await phone.waitForSelector("#home-heading");
  assert.equal(await phone.isVisible("#personal-entry"), false);
  await verified.waitFor();
  await phone.reload();
  await phone.getByRole("button", { name: "Verify device", exact: true }).waitFor();
  assert.equal(await phone.isVisible("#device-unlock"), false);
  await activate("#verification-action");
  await verified.waitFor();
  assert.equal(await phone.isVisible("#personal-entry"), false);
  await activate("#choose-vault");
  await phone.waitForSelector("#device-unlock");
  assert.equal(await phone.isVisible("#unlocked"), false);
  await openDeviceSettings(fixture.owner, secret);
  const before = await deviceInventory(fixture.owner);
  assert.equal(before.length, 1);
  assert.equal(before[0].id, grants[0].id);
  assert.equal(before[0].used, null);
  assert.equal(before[0].eligible, false);
  await activate("#device-unlock");
  await checkSavedLogin(phone, fixture.password);
  await fixture.outage?.verifyLookup(phone);
  const [used] = await deviceInventory(fixture.owner);
  assert.equal(used.id, grants[0].id);
  assert.ok(used.used >= used.enrolled);
  await activate("#lock");
  await activate("#account-button");
  await activate("#profile-button");
  await phone.getByRole("button", { name: "Remove from account", exact: true }).waitFor();
  await activate("#account-device-list button");
  await activate("#remove-account-device");
  await signBackInLocked(phone);
  assert.deepEqual(await deviceInventory(fixture.owner), []);
  await phone.getByRole("button", { name: "Register device", exact: true }).waitFor();
  assert.equal(await phone.isVisible("#device-unlock"), false);
  await activate("#choose-vault");
  await phone.fill("#passphrase", secret);
  await activate("#unlock");
  await checkSavedLogin(phone, fixture.password);
  await fixture.outage?.verifyLookup(phone);
  assert.deepEqual(fixture.failures, []);
}

async function householdRolePage(fixture, subject) {
  fixture.issuer.setClaims({ sub: subject, exp: Math.floor(Date.now() / 1000) + 900 });
  const page = await fixture.newPage();
  await page.goto(fixture.origin);
  await page.click("#sign-in-link");
  await page.getByRole("link", { name: "Primary sign-in", exact: true }).click();
  await page.waitForSelector("#create-personal");
  return page;
}

async function expectRecoveryDenial(page, id, action) {
  const result = await page.evaluate(async ({ id, action }) => {
    const session = await (await fetch("/v1/session")).json();
    const reply = await fetch("/v1/recovery-requests/" + action, {
      method: "POST", headers: { "X-CSRF-Token": session.csrf, "Content-Type": "application/json" },
      body: JSON.stringify({ id }),
    });
    return reply.status;
  }, { id, action });
  assert.equal(result, 403);
}

function checkRecoveryTrail(directory, id, owner, approver) {
  const db = new DatabaseSync(join(directory, "vault.sqlite"), { readOnly: true });
  try {
    const events = db.prepare("SELECT actor, action FROM vault_recovery_audit WHERE recovery_request=? ORDER BY rowid").all(id);
    assert.deepEqual(events.map(event => [event.actor, event.action]), [
      [owner, "requested"], [approver, "approved"], [owner, "material_released"],
      [owner, "material_released"], [owner, "completed"],
    ]);
    assert.equal(db.prepare("SELECT count(*) AS n FROM vault_recovery_requests").get().n, 0);
  } finally {
    db.close();
  }
}

async function checkHouseholdRecovery(fixture, organizer, approver) {
  const { database, secret, subject } = fixture;
  const phone = await openAccountProfile(fixture, { provider: "Primary sign-in" });
  const { admin, member } = await inviteToFamily(fixture, organizer);
  await member.click("#accept");
  await member.getByText("Invitation accepted.").waitFor();
  await registerProfile(phone, "Member phone");
  await phone.waitForSelector("#verification[data-tone=good]");
  await phone.click("#choose-vault");
  await phone.fill("#passphrase", secret);
  await phone.click("#unlock");
  await phone.waitForSelector("#unlocked");
  const kit = await activatePhoneKit(phone, secret);
  await verifyRegisteredAccount(phone, "Member phone");
  await openDeviceSettings(phone, secret);
  await grantAndLockPersonal(phone);
  const before = vaultSnapshot(database);
  await phone.click("#passphrase-help > summary");
  const [request] = await Promise.all([
    phone.waitForResponse(r => r.url().endsWith("/v1/recovery-requests") && r.request().method() === "POST"),
    phone.click("#request-recovery"),
  ]);
  const { id } = await request.json();
  await phone.getByText("Waiting for recovery approval.", { exact: true }).waitFor();
  assert.equal(await phone.isVisible("#recovery-form"), false);
  await expectRecoveryDenial(phone, id, "material");
  await expectRecoveryDenial(phone, id, "approve");

  await admin.reload();
  await admin.getByRole("button", { name: "Remove member for " + subject }).waitFor();
  const queue = await admin.evaluate(async () => (await fetch("/v1/recovery-requests")).json());
  assert.equal(queue.mayReview, false);
  assert.deepEqual(queue.pending, []);
  await expectRecoveryDenial(admin, id, "approve");
  const reviewer = await householdRolePage(fixture, approver);
  await reviewer.click("#review-recovery summary");
  await reviewer.getByRole("button", { name: "Approve recovery for " + subject, exact: true }).click();
  await reviewer.getByText("Recovery approved.", { exact: true }).waitFor();
  for (const other of [admin, reviewer]) {
    await expectRecoveryDenial(other, id, "material");
    assert.equal(await other.evaluate(async () => (await fetch("/v1/vault")).json()), null);
  }
  await phone.click("#refresh-recovery-status");
  await phone.waitForSelector("#recovery-form");
  const next = randomUUID();
  const submit = async code => {
    await phone.fill("#recovery-code", code);
    await phone.fill("#recovery-next", next);
    await phone.fill("#recovery-confirmation", next);
    await phone.getByRole("button", { name: "Recover vault", exact: true }).click();
  };
  await submit("OP1-" + randomBytes(32).toString("base64url"));
  await phone.waitForSelector('#recovery-code[aria-invalid="true"]');
  assert.equal(await phone.inputValue("#recovery-code"), "");
  assert.deepEqual(vaultSnapshot(database), before);
  await submit(kit);
  await phone.getByText("Vault recovered. Unlock with your new passphrase.", { exact: true }).waitFor();
  await expectRecoveryDenial(phone, id, "material");
  checkRecoveryTrail(database, id, subject, approver);
  await verifyRegisteredAccount(phone, "Member phone");
  await phone.click("#passphrase-help > summary");
  await phone.waitForSelector("#no-recovery-kit");
  await unlockAfterReplacement(phone, secret, next);
  await checkSavedLogin(phone, fixture.password);
  await fixture.outage?.verifyLookup(phone);
  const after = vaultSnapshot(database);
  assert.notEqual(after.key, before.key);
  assert.equal(after.login, before.login);
  assert.deepEqual(fixture.failures, []);
}

for (const offline of [false, true]) {
  test("Android household recovery separates the organizer, approver and Personal owner with openWallet " +
    (offline ? "unreachable" : "absent"), { timeout: 70_000 }, async t => {
    const family = { id: "home" };
    const recovery = { kind: "household", id: family.id };
    const organizer = "family-organizer";
    const approver = "recovery-approver";
    const fixture = await deviceFixture(t, offline, {
      family, configured: true, recoveryScope: { ...recovery, role: "member" },
      second: { subject: organizer, tenant: "synthetic", family: { ...family, bootstrapOrganizer: true } },
      additionalAccounts: [{ subject: approver, tenant: "synthetic", recoveryScope: { ...recovery, role: "approver" } }],
    });
    await checkHouseholdRecovery(fixture, organizer, approver);
  });
}

async function inviteToFamily(fixture, organizer) {
  const { origin, owner, subject } = fixture;
  const admin = await householdRolePage(fixture, organizer);
  await admin.goto(origin + "/family/");
  await admin.fill("#subject", subject);
  await admin.getByRole("button", { name: "Invite member", exact: true }).click();
  await admin.getByText("Invitation created for the account.").waitFor();
  const member = await owner.context().newPage();
  await member.goto(origin + "/family/");
  await member.getByRole("button", { name: "Accept invitation" }).waitFor();
  return { admin, member };
}

async function openHousehold(page, code) {
  await page.fill("#unlock-code", code);
  await page.click("#open");
  await page.locator("#vault-title").filter({ hasText: "Family · home · utilities" }).waitFor();
}

async function readHouseholdLogin(page, password) {
  await page.getByRole("button", { name: "Shared fixture", exact: true }).click();
  await page.click("#reveal");
  await page.waitForSelector("#revealed");
  assert.ok(await page.innerText("#revealed") === password);
}

async function grantFamilyRole(page, subject, role) {
  await page.fill("#member-subject", subject);
  await page.selectOption("#member-role", role);
  const [saved] = await Promise.all([
    page.waitForResponse(response => response.request().method() === "PUT" && response.url().endsWith("/members")),
    page.getByRole("button", { name: "Save member role", exact: true }).click(),
  ]);
  assert.equal(saved.status(), 200);
  await page.getByText("Member role saved.").waitFor();
}

async function checkDelayedFamilySave(draft, owner, subject) {
  await draft.click("#new-login");
  await draft.getByText(/You and 1 other member can read/).waitFor();
  await draft.fill("#title", "Stale save");
  await draft.fill("#password", randomUUID());
  // Hold the sealed PUT after revalidation. A role changes while the number
  // of recipients stays the same. The service must enforce the review too.
  const path = "**/v1/household-vaults/*/items/*";
  await draft.route(path, async route => {
    try {
      await grantFamilyRole(owner, subject, "editor");
    } finally {
      await route.continue();
    }
  }, { times: 1 });
  const [result] = await Promise.all([
    draft.waitForResponse(path),
    draft.getByRole("button", { name: "Save shared login", exact: true }).click(),
  ]);
  assert.equal(result.status(), 409);
  await draft.getByText(/The Family save was declined/).waitFor();
  assert.equal(await draft.inputValue("#password"), "");
  assert.equal(await draft.isVisible("#unlocked"), false);
  await grantFamilyRole(owner, subject, "manager");
}

async function checkHouseholdGrant(fixture, organizer, subject) {
  const { owner, origin, database } = fixture;
  const before = vaultSnapshot(database);
  const { admin, member } = await inviteToFamily(fixture, organizer);
  await member.click("#accept");
  await member.getByText("Invitation accepted.").waitFor();
  const recipient = await householdRolePage(fixture, subject);
  await admin.reload();
  await admin.fill("#subject", subject);
  await admin.getByRole("button", { name: "Invite member", exact: true }).click();
  await admin.getByText("Invitation created for the account.").waitFor();
  await recipient.goto(origin + "/family/");
  await recipient.click("#accept");
  await recipient.getByText("Invitation accepted.").waitFor();

  const shared = await createSharedFixture(owner, "utilities");
  await recipient.goto(origin + "/shared/");
  await recipient.getByText("No shared vaults are assigned to this account.").waitFor();
  await openHousehold(owner, shared.code);
  const draft = await owner.context().newPage();
  draft.setDefaultTimeout(7_500);
  await draft.goto(origin + "/shared/");
  await openHousehold(draft, shared.code);
  await draft.click("#new-login");
  await draft.getByText(/Family home owns this login in utilities.*Only you/).waitFor();
  assert.equal(await draft.getAttribute("#title", "aria-describedby"), "login-audience");
  await draft.fill("#title", "Withdrawn draft");
  await draft.fill("#password", randomUUID());
  const writes = [];
  draft.on("request", request => {
    if (request.method() === "PUT") writes.push(new URL(request.url()).pathname);
  });
  await owner.click("#membership summary");
  assert.ok(await owner.locator("#member-role option[value=guest]").isDisabled());
  await grantFamilyRole(owner, subject, "manager");
  await draft.getByRole("button", { name: "Save shared login", exact: true }).click();
  await draft.getByText(/Family access changed/).waitFor();
  assert.equal(await draft.inputValue("#password"), "");
  assert.equal(await draft.textContent("#login-audience"), "");
  assert.deepEqual(writes, []);
  await checkDelayedFamilySave(draft, owner, subject);
  await draft.close();
  checkStoredDestinations(database, false);
  await recipient.click("#vaults-button");
  await recipient.getByText("Family sharing · home", { exact: true }).waitFor();
  await recipient.getByRole("button", { name: /utilities/ }).click();
  await openHousehold(recipient, shared.code);
  await readHouseholdLogin(recipient, shared.password);
  await admin.reload();
  await admin.getByRole("button", { name: "Remove member for " + fixture.subject }).click();
  await admin.getByText("Access removed.").waitFor();
  await owner.click("#refresh-items");
  await owner.waitForSelector("#locked");
  assert.equal(await owner.locator("#items button").count(), 0);
  await recipient.click("#refresh-items");
  await recipient.waitForSelector("#rotation-needed");
  assert.equal(await recipient.isVisible("#new-login"), false);
  await recipient.click("#rotation summary");
  await recipient.click("#generate-replacement");
  const next = await recipient.inputValue("#replacement-code");
  assert.ok(next.length === 43 && next !== shared.code);
  await recipient.check("#replacement-saved");
  await recipient.click("#rotate");
  await recipient.getByText(/Shared vault key rotated/).waitFor();
  await recipient.click("#lock");
  await recipient.fill("#unlock-code", shared.code);
  await recipient.click("#open");
  await recipient.getByText(/Could not unlock the shared vault/).waitFor();
  await openHousehold(recipient, next);
  await readHouseholdLogin(recipient, shared.password);
  await owner.goto(origin);
  await owner.fill("#passphrase", fixture.secret);
  await owner.click("#unlock");
  await checkSavedLogin(owner, fixture.password);
  await fixture.outage?.verifyLookup(owner);
  assert.deepEqual(vaultSnapshot(database), before);
  assert.deepEqual(fixture.failures, []);
}

for (const offline of [false, true]) {
  test("Family grants preserve a shared login after departure with openWallet " + (offline ? "unreachable" : "absent"),
    { timeout: 65_000 }, async t => {
      const family = { id: "home", sharedGroups: ["utilities"] };
      const organizer = "family-organizer";
      const recipient = "recipient";
      const fixture = await deviceFixture(t, offline, {
        family, configured: true,
        second: { subject: organizer, tenant: "synthetic", family: { ...family, bootstrapOrganizer: true } },
        additionalAccounts: [{ subject: recipient, tenant: "synthetic", family }],
      });
      await checkHouseholdGrant(fixture, organizer, recipient);
    });
}

async function organizationProfile(t, offline, companies, { fixtureTls, clock } = {}) {
  const additionalAccounts = [];
  const companyVaults = [];
  if (companies) {
    // Run against the Employee candidate. No mock destination or successful
    // unlock is substituted when its protected service is missing.
    const { keyFile } = await import("../fixtures/employee.ts");
    for (const id of ["studio", "lab"]) {
      const subject = id + "-admin";
      additionalAccounts.push({ tenant: "synthetic", subject, organization: { id, role: "member" } });
      companyVaults.push({ tenant: "synthetic", id, keys: [await keyFile(t)], superAdmins: [subject] });
    }
  }
  return deviceFixture(t, offline, {
    configured: true, fixtureTls, clock, additionalAccounts, companyVaults: companies ? companyVaults : undefined,
    ownerBrowser,
    channel: windowsMode ? "msedge" : "chromium",
    family: { id: "home", bootstrapOrganizer: true, sharedGroups: ["utilities"] },
    organization: { id: "studio", role: "member", memberOf: ["lab", "club"] },
  });
}

function employeeButton(root, company) {
  return root.getByRole("button", { name: new RegExp("Employee · " + company + ".*Locked.*Company owned") });
}

async function assertLockedWork(page, company, tap) {
  await page.locator("#locked").getByText("Company · " + company, { exact: true }).waitFor();
  await scan(page, "Locked Employee");
  assert.equal(await page.isVisible("#work"), false);
  for (const field of ["title", "username", "password"]) assert.equal(await page.inputValue("#" + field), "");
  assert.equal(await page.textContent("#effect"), "");
  assert.equal(await page.isVisible("#confirm"), false);
  const unlock = page.getByRole("button", { name: "Unlock Employee", exact: true });
  await unlock.waitFor();
  if (tap) await tap("#unlock");
  else await activate(page, unlock);
  await page.locator("#work").waitFor();
  assert.equal(await page.locator("#records button").count(), 0);
  assert.match(await page.innerText("#ownership"), new RegExp(company + " owns.*Super Admins"));
}

async function reviewWorkLogin(page, company, tap) {
  const press = tap ?? (selector => activate(page, page.locator(selector)));
  const fill = (selector, value) => tap ? page.fill(selector, value) : enterText(page, page.locator(selector), value);
  await press("#new");
  assert.equal(await page.innerText("#editor-company"), company);
  assert.equal(await page.innerText("#editor-purpose"), "Save to Employee");
  await fill("#title", "Work fixture");
  await fill("#username", "sample");
  await fill("#password", randomUUID());
  await press("#save");
  await page.locator("#confirm").waitFor();
  await scan(page, "Review Employee ownership");
  assert.match(await page.innerText("#effect"), new RegExp(company + ".*Only you.*Super Admins"));
}

function checkStoredDestinations(database, companies, saved = true) {
  const db = new DatabaseSync(join(database, "vault.sqlite"), { readOnly: true });
  try {
    assert.deepEqual(db.prepare("SELECT version FROM household_items").all().map(row => row.version), [1]);
    assert.equal(db.prepare("SELECT COUNT(*) AS n FROM vault_wallet_passkeys").get().n, 0);
    if (companies) {
      const rows = db.prepare(`SELECT company, revision FROM employee_history h
        JOIN employee_scopes s ON h.scope = s.scope`).all();
      assert.deepEqual(rows.map(row => [row.company, row.revision]), saved ? [["lab", 1]] : []);
    }
  } finally {
    db.close();
  }
}

async function reviewDesktopDestinations(owner) {
  await activate(owner, owner.locator("#vaults-button"));
  const panel = owner.locator("#vault-directory");
  await activate(owner, employeeButton(panel, "studio"));
  for (const company of ["studio", "lab"]) {
    await assertLockedWork(owner, company);
    await reviewWorkLogin(owner, company);
    await assertFocus(owner.getByRole("button", { name: "Cancel", exact: true }));
    await owner.keyboard.press("Enter");
    await owner.locator("#confirm").waitFor({ state: "hidden" });
    await activate(owner, owner.locator("#vaults-button"));
    await panel.getByRole("button", { name: new RegExp("Employee · " + company + ".*Selected.*Unlocked") }).waitFor();
    if (company === "studio") await activate(owner, employeeButton(panel, "lab"));
  }
  await activate(owner, panel.getByRole("button", { name: /utilities.*Locked/ }));
  await owner.locator("#unlock-code:enabled").waitFor();
  assert.equal(await owner.isVisible("#unlocked"), false);
  assert.equal(await owner.inputValue("#unlock-code"), "");
}

async function checkBusinessSwitch(phone, view) {
  const press = view ? selector => view.tapInWebView(phone, selector) : selector => phone.tap(selector);
  async function choose(panel, company) {
    const button = employeeButton(panel, company);
    if (view) await view.tapInWebView(phone, button, view.fixture.origin + "/employee/#company=" + company);
    else await button.getByText("Employee · " + company, { exact: true }).tap();
    await assertLockedWork(phone, company, press);
    await reviewWorkLogin(phone, company, press);
  }
  await choose(phone.locator("#home-directory"), "studio");
  await press("#cancel");
  await press("#vaults-button");
  const panel = phone.locator("#vault-directory");
  await panel.getByRole("button", { name: /Employee · studio.*Selected.*Unlocked/ }).waitFor();
  await choose(panel, "lab");
  await press("#accept");
  await phone.getByText("Saved company login at revision 1.", { exact: true }).waitFor();
  await phone.getByRole("button", { name: "Lock Employee", exact: true }).waitFor();
  await press("#lock");
  await phone.waitForSelector("#locked");
  assert.equal(await phone.inputValue("#password"), "");
}

async function checkHomeScreenPicker(fixture) {
  const { database, owner, secret, password, origin, outage } = fixture;
  const before = vaultSnapshot(database);
  const shared = await createSharedFixture(owner, "utilities");
  const page = await fixture.newPage(devices["Pixel 7"]);
  const tap = selector => page.tap(selector);
  const panel = page.getByRole("dialog", { name: "Vaults", exact: true });
  const personal = panel.getByRole("button", { name: /Personal.*Selected.*Unlocked/ });
  const household = panel.getByRole("button", { name: /utilities.*Locked.*manager/ });
  const locked = page.locator("#locked");
  const accountMenu = page.getByRole("button", { name: "Account menu", exact: true });
  const vaults = page.getByRole("button", { name: "Vaults", exact: true });
  async function checkWidth() {
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
      "The touch viewport should not scroll horizontally");
  }
  async function background() {
    await useInstalledAndroidDisplayMode(page);
    await setBackground(page, true);
    assert.ok(await locked.isVisible());
    assert.equal(await page.isVisible("#vaults-view"), false);
    assert.equal(await page.locator("#vault-directory button").count(), 0);
    await setBackground(page, false);
    assert.ok(await locked.isVisible());
  }

  // Use a separate touch browser without the Android Keystore bridge or QA samples.
  await page.goto(origin);
  await tap("#sign-in-link");
  await page.getByRole("link", { name: "Primary sign-in", exact: true }).tap();
  await locked.waitFor();
  assert.ok(await page.evaluate(() => !globalThis.openPassAccount && !globalThis.openPassDevice));
  await page.fill("#passphrase", secret);
  await tap("#unlock");
  await checkSavedLogin(page, password);
  await outage?.verifyLookup(page);
  await page.getByRole("button", { name: "Lock vault", exact: true }).waitFor();
  await accountMenu.tap();
  await vaults.tap();
  await personal.waitFor();
  await checkWidth();
  await panel.getByText("Family · home", { exact: true }).waitFor();
  await household.waitFor();
  for (const company of ["studio", "lab"]) {
    const group = panel.locator("section").filter({ hasText: "Employee · " + company });
    await employeeButton(group, company).waitFor();
    await group.getByText(/authorized Super Admins can recover and transfer/).waitFor();
  }
  assert.equal(await panel.getByRole("button", { name: /Employee ·/ }).count(), 2);
  await scan(page, "Home Screen account picker");
  await background();
  assert.equal(await page.locator("#protected-fields dd").count(), 0);
  assert.equal(await page.inputValue("#passphrase"), "");

  await accountMenu.tap();
  await vaults.tap();
  await panel.getByRole("button", { name: /Personal.*Selected.*Locked/ }).waitFor();
  await household.tap();
  await page.locator("#unlock-code:enabled").waitFor();
  assert.equal(await page.inputValue("#unlock-code"), "");
  await openHousehold(page, shared.code);
  await readHouseholdLogin(page, shared.password);
  await page.getByRole("button", { name: "Lock shared vault" }).waitFor();
  await vaults.tap();
  await panel.getByRole("button", { name: /utilities.*Selected.*Unlocked/ }).waitFor();
  await background();
  assert.equal(await page.textContent("#revealed"), "");
  assert.equal(await page.inputValue("#unlock-code"), "");

  await vaults.tap();
  await employeeButton(panel, "studio").tap();
  await assertLockedWork(page, "studio", tap);
  await reviewWorkLogin(page, "studio", tap);
  await checkWidth();
  // A review left on screen must not be confirmable after the app returns.
  await background();
  assert.equal(await page.isVisible("#confirm"), false);
  assert.equal(await page.inputValue("#password"), "");
  assert.equal(await page.textContent("#effect"), "");
  checkStoredDestinations(database, true, false);
  await vaults.tap();
  await panel.getByRole("button", { name: /Employee · studio.*Selected.*Locked/ }).waitFor();
  await employeeButton(panel, "lab").tap();
  await assertLockedWork(page, "lab", tap);
  await reviewWorkLogin(page, "lab", tap);
  await tap("#accept");
  await page.getByText("Saved company login at revision 1.", { exact: true }).waitFor();
  await page.getByRole("button", { name: "Lock Employee" }).tap();
  await locked.waitFor();
  await vaults.tap();
  await panel.getByRole("button", { name: /Personal.*Locked/ }).tap();
  await page.locator("#passphrase:visible").waitFor();
  assert.equal(await page.inputValue("#passphrase"), "");
  assert.equal(await page.isVisible("#unlocked"), false);
  await page.fill("#passphrase", secret);
  await tap("#unlock");
  await checkSavedLogin(page, password);
  await outage?.verifyLookup(page);
  await tap("#kit-settings summary");
  await page.locator("#kit-passphrase").waitFor();
  assert.equal(await page.isVisible("#kit-phone"), false);
  await page.getByRole("button", { name: "Lock vault", exact: true }).tap();
  await locked.waitFor();
  checkStoredDestinations(database, true);
  assert.deepEqual(vaultSnapshot(database), before);
  outage?.assertNoFurtherRequests();
  assert.deepEqual(fixture.failures, []);
}

if (process.env.OPENPASS_TEST_HOME_SCREEN_PICKER === "1") {
  for (const offline of [false, true]) {
    test("Android Home Screen picker clears a pending save with openWallet " + (offline ? "unreachable" : "absent"),
      { timeout: 90_000 }, async t => checkHomeScreenPicker(await organizationProfile(t, offline, true)));
  }
}

async function seedPickerBaseline(fixture) {
  const { database, owner, origin, secret, password } = fixture;
  const before = vaultSnapshot(database);
  const shared = await createSharedFixture(owner, "utilities");
  await owner.goto(origin);
  await owner.fill("#passphrase", secret);
  await owner.click("#unlock");
  await checkSavedLogin(owner, password);
  await fixture.outage?.verifyLookup(owner);
  return { before, shared };
}

async function checkMixedPicker(fixture, companies, view) {
  const { database, owner } = fixture;
  const { before, shared } = await seedPickerBaseline(fixture);
  await owner.click("#choose-vault");
  const panel = owner.getByRole("dialog", { name: "Vaults" });
  await panel.getByText("Family · home", { exact: true }).waitFor();
  await panel.getByRole("button", { name: /Personal.*Selected.*Unlocked/ }).waitFor();
  const household = panel.getByRole("button", { name: /utilities.*Locked.*manager/ });
  await household.waitFor();
  await scan(owner, "Personal vault picker");
  assert.equal(await panel.getByRole("button", { name: /Employee ·/ }).count(), companies ? 2 : 0);
  await panel.getByRole("button", { name: /Personal.*Selected/ }).press("Enter");
  assert.equal(await owner.innerText("#current-state"), "Unlocked");
  await owner.click("#choose-vault");
  await household.press("Enter");
  await owner.locator("#unlock-code:enabled").waitFor();
  assert.equal(await owner.isVisible("#unlocked"), false);
  await openHousehold(owner, shared.code);
  await readHouseholdLogin(owner, shared.password);
  await scan(owner, "Unlocked Family");
  const phone = await openAccountProfile(fixture, {
    provider: "Primary sign-in", phonePage: view?.page, authTab: !!view,
  });
  const home = phone.locator("#home-directory");
  await home.getByRole("button", { name: /utilities.*Locked.*manager/ }).waitFor();
  await phone.getByRole("region", { name: "Family · home" }).locator("#choose-vault").waitFor();
  await home.getByRole("heading", { name: "Companies", exact: true }).waitFor();
  const club = home.locator(".directory-card > li").filter({ hasText: "club" });
  await club.getByText("No vaults assigned", { exact: true }).waitFor();
  assert.equal(await club.getByRole("button").count(), 0);
  assert.equal(await home.getByRole("button", { name: /Employee ·/ }).count(), companies ? 2 : 0);
  if (!view) {
    for (const width of [320, 384, 768]) {
      await phone.setViewportSize({ width, height: 800 });
      assert.ok(await phone.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    }
    await phone.setViewportSize({ width: 360, height: 740 });
  }
  assert.ok(await phone.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  await scan(phone, "Grouped vaults home");
  if (companies) {
    await reviewDesktopDestinations(owner);
    checkStoredDestinations(database, true, false);
    await checkBusinessSwitch(phone, view);
  } else {
    await home.getByRole("button", { name: /utilities/ }).tap();
    await phone.locator("#unlock-code:enabled").waitFor();
    assert.equal(await phone.isVisible("#unlocked"), false);
    await openHousehold(phone, shared.code);
    await readHouseholdLogin(phone, shared.password);
  }
  checkStoredDestinations(database, companies);
  assert.deepEqual(vaultSnapshot(database), before);
  fixture.outage?.assertNoFurtherRequests();
  assert.deepEqual(fixture.failures, []);
}

async function expireEmployeeReview(phone, tap, remaining, advance) {
  await tap("#keep-working");
  await tap("#save");
  await phone.locator("#confirm").waitFor();
  assert.match(await phone.innerText("#effect"), /lab.*Only you.*Super Admins/);
  assert.match(await phone.innerText("#review-warning"), /Unsaved changes/);
  assert.ok(await phone.evaluate(() => document.getElementById("review-left").textContent ===
    document.getElementById("save-left").textContent));
  assert.ok(await remaining() > 0);
  await advance(await remaining() + 50);
  await phone.locator("#locked").waitFor();
  assert.match(await phone.innerText("#status"), /access expired.*Sign in again/);
  for (const id of ["confirm", "work", "renew-dialog"]) assert.equal(await phone.isVisible("#" + id), false);
  for (const id of ["title", "website", "username", "password"]) assert.equal(await phone.inputValue("#" + id), "");
  for (const id of ["effect", "editor-company", "review-left"]) assert.equal(await phone.textContent("#" + id), "");
  await tap("#sign-in-again");
}

async function reopenEmployeeAfterSignIn(fixture, phone, company, clock, previousDeadline, tap) {
  await phone.locator("#sign-in-link").waitFor();
  assert.equal(phone.url(), fixture.origin + "/");
  assert.match(await phone.innerText("#status"), /choose your company/);
  // Employee access can end while the account session is still current.
  assert.equal(await sessionStatus(phone), 200);
  const now = Math.floor(clock() / 1000);
  fixture.issuer.setClaims({ acr: employeeAssurance, auth_time: now, iat: now, exp: now + 900 });
  await redeemToLockedHome(phone);
  await employeeButton(phone.locator("#home-directory"), company).tap();
  const reply = phone.waitForResponse("**/v1/employee/unlock");
  await assertLockedWork(phone, company, tap);
  const { until } = await (await reply).json();
  assert.ok(until > previousDeadline);
  assert.equal(until, (now + 300) * 1000);
  assert.equal(await phone.isVisible("#editor"), false);
  assert.equal(await phone.isVisible("#confirm"), false);
  await tap("#new");
  assert.equal(await phone.innerText("#editor-company"), company);
  for (const field of ["title", "website", "username", "password"]) {
    assert.equal(await phone.inputValue("#" + field), "");
  }
}

async function checkEmployeeRestart(t, { offline, expired }) {
  let offset = 0;
  const clock = () => Date.now() + offset;
  const fixture = await organizationProfile(t, offline, true, { clock });
  const { before } = await seedPickerBaseline(fixture);
  const phone = await openAccountProfile(fixture, { provider: "Primary sign-in", authTab: !expired });
  const operations = [];
  phone.on("request", request => {
    const { origin, pathname } = new URL(request.url());
    if (origin === fixture.origin && /^\/v1\/employee\/(unlock|save|confirm)$/.test(pathname)) operations.push(pathname);
  });
  const tap = selector => {
    if (selector === "#unlock") operations.push("tap");
    return phone.tap(selector);
  };
  await employeeButton(phone.locator("#home-directory"), "lab").tap();
  await phone.locator("#locked").getByText("Company · lab", { exact: true }).waitFor();
  await phone.clock.install({ time: new Date() });
  const response = phone.waitForResponse(r => r.url().endsWith("/v1/employee/unlock") && r.ok());
  await assertLockedWork(phone, "lab", tap);
  const { until } = await (await response).json();
  const remaining = async () => until - await phone.evaluate(() => Date.now());
  assert.ok(await remaining() > 250_000);
  assert.match(await phone.innerText("#access-left"), /^[45]:[0-5]\d$/);
  assert.equal(await phone.isVisible("#access-warning"), false);
  await tap("#new");
  await phone.fill("#title", "Unsaved");
  await phone.fill("#website", "https://work.example.test/");
  await phone.fill("#username", "sample");
  await phone.fill("#password", randomUUID());
  await tap("#renew");
  await assertFocus(phone.locator("#keep-working"));
  await tap("#keep-working");
  assert.equal(await phone.inputValue("#title"), "Unsaved");
  // Advance the disposable service with the page so a new sign-in
  // cannot accidentally reuse an already expired authorization.
  const advance = async ms => {
    offset += ms;
    await phone.clock.fastForward(ms);
  };
  await advance(await remaining() - 25_000);
  await phone.locator("#save-warning").waitFor();
  assert.match(await phone.innerText("#save-warning"), /Unsaved changes/);
  assert.match(await phone.innerText("#save-left"), /^0:[12]\d$/);
  await tap("#renew-editor");
  assert.match(await phone.innerText("#renew-note"), /locks Employee.*clears any unsaved changes/);
  if (expired) {
    await expireEmployeeReview(phone, tap, remaining, advance);
  } else {
    assert.ok(await remaining() > 0);
    await tap("#continue-sign-in");
  }
  await reopenEmployeeAfterSignIn(fixture, phone, "lab", clock, until, tap);
  assert.deepEqual(operations, ["tap", "/v1/employee/unlock", "tap", "/v1/employee/unlock"]);
  checkStoredDestinations(fixture.database, true, false);
  assert.deepEqual(vaultSnapshot(fixture.database), before);
  fixture.outage?.assertNoFurtherRequests();
  assert.deepEqual(fixture.failures, []);
}

if (process.env.OPENPASS_TEST_EMPLOYEE_PICKER === "1") {
  for (const offline of [false, true]) {
    const wallet = offline ? "unreachable" : "absent";
    test("Android Employee restarts sign-in before expiry with openWallet " + wallet,
      { timeout: 90_000 }, t => checkEmployeeRestart(t, { offline, expired: false }));
    test("Employee picker warns before the original access deadline and discards an expired review with openWallet " + wallet,
      { timeout: 90_000 }, t => checkEmployeeRestart(t, { offline, expired: true }));
  }
}

for (const offline of [false, true]) {
  const wallet = offline ? "unreachable" : "absent";
  test("Family picker keeps grants separate from unconfigured companies with openWallet " + wallet,
    { timeout: 90_000 }, async t => checkMixedPicker(await organizationProfile(t, offline, false), false));
  if (process.env.OPENPASS_TEST_EMPLOYEE_PICKER === "1") {
    test("Employee picker isolates Family and two companies with openWallet " + wallet,
      { timeout: 90_000 }, async t => checkMixedPicker(await organizationProfile(t, offline, true), true));
    if (process.env.OPENPASS_WEBVIEW_AVD) {
      test("Android WebView checks the Employee picker with openWallet " + wallet,
        { timeout: 180_000 }, async t => {
          const view = await webViewFixture(t, offline, { companies: true });
          await checkMixedPicker(view.fixture, true, view);
        });
    }
  }
}

if ((linuxApproval || windowsMode) && process.env.OPENPASS_TEST_EMPLOYEE_PICKER === "1") {
  for (const offline of [false, true]) {
    const desktop = windowsMode ? "Windows " + windowsMode : "Linux";
    test(desktop + " destination switch with openWallet " + (offline ? "unreachable" : "absent"),
      { timeout: 110_000 }, async t => {
        const fixture = await organizationProfile(t, offline, true);
        const signIn = await startApprovalDesktop(t, fixture, windowsMode);
        const owner = await signIn("picker");
        await checkMixedPicker({ ...fixture, owner }, true);
      });
  }
}

async function returnToDirectory(phone) {
  const [response] = await Promise.all([
    phone.waitForResponse("**/v1/vault-directory"),
    phone.click("#back-to-vaults"),
  ]);
  assert.equal(response.status(), 200);
  await phone.locator("#home-status").filter({ hasText: /^$/ }).waitFor({ state: "attached" });
  await assertVerifiedLock(phone, "#home-heading");
  return response.json();
}

async function checkFamilyDirectory(fixture, family, organizer) {
  const { owner, secret, password, outage, database, origin } = fixture;
  const baseline = vaultSnapshot(database);
  await createSharedFixture(owner);
  await owner.goto(origin);
  await openDeviceSettings(owner, secret);
  const phone = await openAccountProfile(fixture, { provider: "Primary sign-in" });
  await registerAndGrantPersonal(phone, secret, "Member phone");
  const grants = await deviceInventory(owner);
  assert.equal(grants.length, 1);
  const { admin, member } = await inviteToFamily(fixture, organizer);
  const current = phone.getByRole("region", { name: "Current vault", exact: true });
  const familyName = "Family · " + family.id;
  const group = phone.getByRole("region", { name: familyName, exact: true });
  assert.equal((await returnToDirectory(phone)).family, null);
  await current.locator("#choose-vault").click();

  await member.click("#accept");
  await member.getByText("Invitation accepted.").waitFor();
  const directory = await returnToDirectory(phone);
  assert.equal(directory.family, family.id);
  assert.equal(directory.shared.length, 1);
  await group.getByRole("heading", { name: familyName, level: 2 }).waitFor();
  await group.getByText("Only you control your Personal vault.").waitFor();
  assert.equal(await group.locator("#choose-vault").count(), 1);
  assert.equal(await group.locator(".vault-choice").count(), 0);
  assert.equal(await phone.locator("#home-directory .vault-choice").count(), 1);
  assert.equal(await phone.locator("#home-directory .sample-tag").count(), 0);
  for (const width of [320, 384, 768]) {
    await phone.setViewportSize({ width, height: 800 });
    assert.ok(await phone.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  }

  // The organizer has no Personal vault and no grant to the member's shared vault.
  assert.equal(await admin.evaluate(async () => (await fetch("/v1/vault")).json()), null);
  const adminDirectory = await admin.evaluate(async () => (await fetch("/v1/vault-directory")).json());
  assert.equal(adminDirectory.family, family.id);
  assert.deepEqual(adminDirectory.shared, []);
  await group.locator("#choose-vault").press("Enter");
  await phone.waitForSelector("#device-unlock");
  assert.equal(await phone.getByText(familyName, { exact: true }).count(), 0);
  await admin.reload();
  await admin.getByRole("button", { name: "Remove member for " + fixture.subject }).click();
  await admin.getByText("Access removed.").waitFor();
  const after = await returnToDirectory(phone);
  assert.equal(after.family, null);
  assert.deepEqual(after.shared, directory.shared);
  await current.locator("#choose-vault").waitFor();
  assert.equal(await group.count(), 0);
  assert.deepEqual(await deviceInventory(owner), grants);
  assert.deepEqual(vaultSnapshot(database), baseline);
  await phone.tap("#unlock-current");
  await checkSavedLogin(phone, password);
  await outage?.verifyLookup(phone);
  assert.deepEqual(vaultSnapshot(database), baseline);
  assert.deepEqual(fixture.failures, []);
}

for (const offline of [false, true]) {
  test("Android directory groups Personal only during active Family membership with openWallet " +
    (offline ? "unreachable" : "absent"), { timeout: 65_000 }, async t => {
    const family = { id: "household-" + "a".repeat(54) };
    const organizer = "household-organizer";
    const fixture = await deviceFixture(t, offline, {
      family, configured: true,
      second: { subject: organizer, tenant: "synthetic", family: { ...family, bootstrapOrganizer: true } },
    });
    await checkFamilyDirectory(fixture, family, organizer);
  });
}

test("Android directory keeps samples separate and waits for Personal selection", { timeout: 60_000 }, async t => {
  const { newPage, origin, secret, failures } = await deviceFixture(t, false);
  const phonePage = await newPage({ viewport: { width: 360, height: 800 }, hasTouch: true });
  await simulateAccountPhone(phonePage);
  // Use the browser's pinned fixture connection for the isolated QA page.
  const response = await phonePage.goto(origin);
  const body = (await response.text()).replace("<!-- android-build -->",
    '<div class="vault-build" data-sample-vaults><b>Test 3.9</b><small>v0.1.0-qa.10</small></div>');
  const headers = await response.allHeaders();
  delete headers["content-length"];
  delete headers["content-encoding"];
  await phonePage.route(origin + "/", route => route.fulfill({ headers, body }));
  const { phone } = await signInPhone(newPage, origin, { phonePage, directoryFirst: true });
  const directory = phone.locator("#home-directory");
  await directory.locator(".sample-tag").last().waitFor();
  assert.deepEqual(await directory.locator(".directory-row strong").allTextContents(), ["Family", "Company A", "Organization B"]);
  assert.deepEqual(await directory.locator("h2").allTextContents(), ["Companies", "Organizations"]);
  assert.equal(await directory.locator("a,button,input").count(), 0);
  assert.equal(await phone.locator("#choose-vault:visible").count(), 1);
  assert.equal(await phone.locator("#locked:visible, #unlock-form:visible, #passphrase-help:visible").count(), 0);
  await registerProfile(phone, "Account phone");
  await phone.locator("#verification[data-tone=good]").waitFor();
  for (const width of [320, 384, 768]) {
    await phone.setViewportSize({ width, height: 820 });
    assert.ok(await phone.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    assert.equal(await phone.isVisible("#personal-entry"), false);
  }
  await phone.setViewportSize({ width: 384, height: 820 });
  await phone.tap("#choose-vault");
  await phone.getByRole("heading", { name: "Unlock Personal" }).waitFor();
  assert.equal(await phone.isVisible("#home-memberships"), false);
  await phone.fill("#passphrase", "discard me");
  await phone.tap("#back-to-vaults");
  await phone.waitForSelector("#home-heading");
  assert.equal(await phone.inputValue("#passphrase"), "");
  assert.equal(await phone.isVisible("#personal-entry"), false);
  await phone.locator("#verification[data-tone=good]").waitFor();
  await phone.tap("#unlock-current");
  assert.equal(await phone.evaluate(() => document.activeElement.id), "passphrase");
  await phone.fill("#passphrase", secret);
  await phone.tap("#unlock");
  await phone.waitForSelector("#unlocked");
  await phone.route("**/v1/vault-directory", route => route.fulfill({ status: 503, json: {} }), { times: 1 });
  await phone.tap("#lock");
  await phone.waitForSelector("#retry-directory");
  assert.equal(await directory.innerText(), "");
  assert.equal(await phone.isVisible("#passphrase"), false);
  await phone.route("**/v1/vault-directory", route => route.fulfill({ json: {
    family: "Household", businesses: [{ id: "Studio", vaults: [] }, { id: "Press", vaults: [] }],
    organizations: [{ id: "Club", vaults: [] }], shared: [],
  } }), { times: 1 });
  await phone.tap("#retry-directory");
  const household = phone.getByRole("region", { name: "Family · Household", exact: true });
  await household.locator("#choose-vault").waitFor();
  assert.equal(await directory.getByText("Family", { exact: true }).count(), 0);
  const blocks = directory.locator(".directory-group");
  assert.deepEqual(await blocks.first().locator("strong").allTextContents(), ["Studio", "Press", "Company A"]);
  assert.deepEqual(await blocks.last().locator("strong").allTextContents(), ["Club", "Organization B"]);
  await phone.tap("#account-button");
  await phone.tap("#sign-out");
  await phone.waitForSelector("#sign-in-link");
  assert.equal(await directory.textContent(), "");
  assert.deepEqual(failures, []);
});
