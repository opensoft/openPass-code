import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { test } from "node:test";
import { chromium, firefox, webkit } from "playwright";
import { createDesktopVaultFixture } from "../fixtures/desktop-vault.mjs";
import { closeHttpsServer } from "../fixtures/oidc-issuer.ts";

const engine = process.env.OPENPASS_TEST_WALLET_BROWSER ?? "chromium";
assert.ok(["chromium", "msedge", "firefox", "webkit"].includes(engine));

async function signOutFixture(t, memberships) {
  const { origin, port, issuer, vault } = await createDesktopVaultFixture("sign-out", {}, memberships);
  t.after(issuer.close);
  vault.listen(port, "127.0.0.1");
  await once(vault, "listening");
  t.after(() => closeHttpsServer(vault));
  const browsers = { chromium, msedge: chromium, firefox, webkit };
  const browser = await browsers[engine].launch(browsers[engine] === chromium ? { channel: engine } : {});
  t.after(() => browser.close());
  t.diagnostic(engine + " " + browser.version());
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  context.setDefaultTimeout(8000);
  return { context, origin };
}

async function openPersonal(context, origin) {
  const personal = await context.newPage();
  await personal.goto(origin, { waitUntil: "domcontentloaded", timeout: 20_000 });
  // Hosted Firefox and Edge can take longer to finish the initial session read under load.
  await personal.locator("#sign-in-link").click({ timeout: 20_000 });
  const value = randomBytes(24).toString("base64url");
  await personal.locator("#create-personal").click();
  await personal.locator("#confirmation").fill(value);
  await personal.locator("#passphrase").fill(value);
  await personal.locator("#unlock").click();
  await personal.locator("#unlocked").waitFor();

  return personal;
}

async function openVaults(context, origin) {
  const personal = await openPersonal(context, origin);
  const shared = await context.newPage();
  await shared.goto(origin + "/shared/");
  await shared.locator("#creation > summary").click();
  await shared.locator("#generate").click();
  const code = await shared.locator("#new-code").inputValue();
  assert.ok(code.length > 0);
  await shared.locator("#create").click();
  await shared.getByText("Shared vault created. Enter its unlock code to open it.").waitFor();
  await shared.locator("#unlock-code").fill(code);
  await shared.locator("#open").click();
  await shared.locator("#unlocked").waitFor();
  return { personal, shared };
}

test(engine + " vault home prevents duplicate Personal creation from a stale setup", async t => {
  const { context, origin } = await signOutFixture(t);
  const owner = await context.newPage();
  await owner.setViewportSize({ width: 320, height: 640 });
  await owner.goto(origin);
  await owner.click("#sign-in-link");
  await owner.getByRole("heading", { name: "My vaults" }).waitFor();
  const peer = await context.newPage();
  await peer.goto(origin);
  const writes = [];
  context.on("request", request => {
    if (request.method() === "PUT" && request.url() === origin + "/v1/vault") writes.push(request.method());
  });
  await peer.click("#account-button");
  await peer.click("#vaults-button");
  assert.equal(await peer.locator("#vault-directory [aria-current]").count(), 0);
  await peer.click("#picker-add");
  await peer.click("#add-personal");
  const secret = randomBytes(24).toString("base64url");
  await owner.click("#create-personal");
  await owner.fill("#passphrase", secret);
  await owner.fill("#confirmation", secret);
  await owner.click("#unlock");
  await owner.locator("#unlocked").waitFor();
  const other = randomBytes(24).toString("base64url");
  await peer.fill("#passphrase", other);
  await peer.fill("#confirmation", other);
  await peer.click("#unlock");
  await peer.getByText("The vault changed. Reload the page before continuing.").waitFor();
  assert.equal(await peer.isVisible("#unlocked"), false);
  await owner.reload();
  await owner.locator("#current-vault").waitFor();
  assert.equal(await owner.innerText("#current-state"), "Locked");
  await owner.click("#home-add");
  const dialog = owner.getByRole("dialog", { name: "Add vault" });
  await dialog.getByText("Already added").waitFor();
  assert.equal(await owner.isVisible("#add-personal"), false);
  assert.equal(await owner.isVisible("#create-personal"), false);
  assert.equal(await dialog.locator(".upcoming-vaults li").count(), 4);
  assert.equal(await dialog.locator(".upcoming-vaults :is(button, a)").count(), 0);
  assert.ok(await dialog.evaluate(node => node.scrollWidth <= node.clientWidth));
  await owner.keyboard.press("Escape");
  assert.equal(await owner.evaluate(() => document.activeElement.id), "home-add");
  await owner.click("#choose-vault");
  assert.equal(await owner.evaluate(() => document.activeElement.id), "passphrase");
  await owner.fill("#passphrase", secret);
  await owner.click("#unlock");
  await owner.locator("#unlocked").waitFor();
  assert.deepEqual(writes, ["PUT"]);
});

test(engine + " vault home preserves Personal focus and clears Family context across retry and sign-out", async t => {
  const { context, origin } = await signOutFixture(t, { family: { id: "household", bootstrapOrganizer: true } });
  const page = await openPersonal(context, origin);
  const endpoint = origin + "/v1/vault-directory";
  const personal = page.locator("#choose-vault");
  const family = page.getByRole("region", { name: "Family · household", exact: true });
  await page.route(endpoint, route => route.fulfill({ status: 503, json: {} }), { times: 1 });
  await page.click("#lock");
  await page.locator("#retry-directory").waitFor();
  assert.equal(await family.count(), 0);
  assert.equal(await personal.isVisible(), true);
  assert.equal(await personal.getAttribute("aria-describedby"), null);

  const pending = Promise.withResolvers();
  await page.route(endpoint, route => pending.resolve(route), { times: 1 });
  await page.click("#retry-directory");
  const delayed = await pending.promise;
  await personal.focus();
  await delayed.continue();
  await family.locator("#choose-vault").waitFor();
  assert.equal(await page.evaluate(() => document.activeElement.id), "choose-vault");
  assert.equal(await personal.getAttribute("aria-describedby"), "home-family-privacy");
  await family.getByText("Only you control your Personal vault.").waitFor();
  assert.equal(await page.innerText("#current-state"), "Locked");
  assert.equal(await page.inputValue("#passphrase"), "");
  await page.click("#account-button");
  await page.click("#sign-out");
  await page.waitForSelector("#sign-in-link");
  assert.equal(await page.textContent("#home-family-name"), "");
  assert.equal(await page.getAttribute("#current-vault", "aria-labelledby"), null);
  assert.equal(await personal.getAttribute("aria-describedby"), null);
});

test(engine + " vault picker groups memberships and switches to the exact locked vault", { timeout: 45_000 }, async t => {
  const { context, origin } = await signOutFixture(t, {
    family: { id: "household", bootstrapOrganizer: true },
    organization: { id: "acme", role: "administrator", memberOf: ["studio"] },
  });
  const { personal, shared } = await openVaults(context, origin);
  const id = await shared.inputValue("#vault");
  await shared.close();
  await personal.bringToFront();
  await personal.setViewportSize({ width: 360, height: 740 });
  await personal.locator("#choose-vault").click();
  const panel = personal.getByRole("dialog", { name: "Vaults" });
  await panel.getByText("Family · household").waitFor();
  for (const id of ["acme", "studio"]) await panel.getByText("Business · " + id).waitFor();
  assert.equal(await panel.evaluate(node => node.scrollWidth <= node.clientWidth), true);
  await panel.locator('[aria-current="true"]').click();
  assert.equal(await personal.innerText("#current-state"), "Unlocked");
  await personal.locator("#choose-vault").click();
  await panel.getByRole("button", { name: "Shared vault · " + id.slice(-8) }).click();
  await personal.waitForURL(origin + "/shared/");
  await personal.locator("#unlock-code:enabled").waitFor();
  assert.equal(await personal.inputValue("#vault"), id);
  assert.equal(await personal.inputValue("#unlock-code"), "");
  assert.equal(await personal.isHidden("#unlocked"), true);
  await personal.locator("#vaults-button").click();
  await panel.getByRole("button", { name: /Shared vault .*Selected/ }).waitFor();
  await panel.getByRole("button", { name: /Personal/ }).click();
  await personal.waitForURL(origin + "/");
  await personal.locator("#passphrase").waitFor();
  assert.equal(await personal.innerText("#current-state"), "Locked");
  assert.equal(await personal.inputValue("#passphrase"), "");
});

test(engine + " vault home opens only the chosen shared membership and clears it on sign-out", async t => {
  const { context, origin } = await signOutFixture(t);
  const { personal, shared } = await openVaults(context, origin);
  const id = await shared.inputValue("#vault");
  await shared.close();
  await personal.reload();
  const choice = personal.locator("#home-directory").getByRole("button", { name: "Shared vault · " + id.slice(-8) });
  await choice.waitFor();
  assert.match(await choice.innerText(), /Locked/);
  await choice.click();
  await personal.waitForURL(origin + "/shared/");
  await personal.locator("#unlock-code:enabled").waitFor();
  assert.equal(await personal.inputValue("#vault"), id);
  assert.equal(await personal.inputValue("#unlock-code"), "");
  await personal.goto(origin);
  await choice.waitFor();
  await personal.click("#account-button");
  await personal.click("#sign-out");
  await personal.locator("#sign-in-link").waitFor();
  assert.equal(await personal.isVisible("#vault-navigation"), false);
  assert.equal(await personal.textContent("#home-directory"), "");
});

test(engine + " vault picker rejects a lost destination instead of selecting another shared vault", async t => {
  const { context, origin } = await signOutFixture(t);
  const { personal, shared } = await openVaults(context, origin);
  await shared.close();
  await personal.goto(origin + "/shared/#vault=unavailable");
  await personal.getByText("This vault is no longer available. Choose another vault.").waitFor();
  assert.equal(await personal.locator("#vault option").count(), 1);
  assert.equal(await personal.inputValue("#vault"), "");
  assert.equal(await personal.isDisabled("#open"), true);
  assert.equal(await personal.isDisabled("#unlock-code"), true);
  assert.equal(await personal.isHidden("#unlocked"), true);
});

test(engine + " vault picker discards late membership data on lock", async t => {
  const { context, origin } = await signOutFixture(t, { family: { id: "private-home", bootstrapOrganizer: true } });
  const page = await openPersonal(context, origin);
  const endpoint = origin + "/v1/vault-directory";
  await page.route(endpoint, async route => {
    const reply = await route.fetch();
    assert.equal(reply.status(), 200);
    await page.evaluate(() => window.dispatchEvent(new Event("pagehide")));
    await route.fulfill({ response: reply });
  });
  const response = page.waitForResponse(endpoint);
  await page.locator("#choose-vault").click();
  await (await response).finished();
  await page.locator("#passphrase").waitFor();
  assert.equal(await page.innerText("#current-state"), "Locked");
  assert.equal(await page.isHidden("#vaults-view"), true);
  assert.equal(await page.textContent("#vault-directory"), "");
});

for (const initiator of ["personal", "shared"]) {
  for (const outcome of ["confirmed", "unconfirmed", "interrupted", "storage failure", "combined failure"]) {
    const accepted = outcome !== "unconfirmed" && outcome !== "combined failure";
    test(engine + " clears both vaults during " + initiator + " sign-out and shows the " + outcome + " result", {
      timeout: 45_000,
    }, async t => {
      const { context, origin } = await signOutFixture(t);
      if (outcome === "interrupted") await context.clock.install();
      const pages = await openVaults(context, origin);
      const page = pages[initiator];
      const peer = initiator === "personal" ? pages.shared : pages.personal;
      if (outcome === "interrupted") {
        // An offline transaction in a second tab delays local storage confirmation.
        await peer.evaluate(() => new Promise(resolve => {
          void navigator.locks.request("openpass-offline-v1", () => new Promise(release => {
            window.releaseStore = release;
            resolve();
          }));
        }));
      }
      if (outcome.endsWith("failure")) {
        // Exercise an unavailable offline store on this disposable page only.
        await page.evaluate(() => {
          // Keep a strong reference to the patched WebKit wrapper until the page closes.
          const locks = navigator.locks;
          const request = locks.request.bind(locks);
          const fault = { locks, triggered: false };
          window.offlineFault = fault;
          locks.request = (name, ...args) => {
            if (name !== "openpass-offline-v1") return request(name, ...args);
            fault.triggered = true;
            return Promise.reject(new Error("Offline storage unavailable"));
          };
        });
      }
      const release = Promise.withResolvers();
      let requests = 0;
      await page.route("**/v1/sign-out", async route => {
        requests++;
        await release.promise;
        if (accepted) await route.continue();
        else await route.fulfill({ status: 503, json: {} });
      });
      await page.bringToFront();
      const response = page.waitForResponse("**/v1/sign-out");
      try {
        const started = page.waitForRequest("**/v1/sign-out");
        if (initiator === "personal") await page.click("#account-button");
        await page.locator("#sign-out").click();
        await started;
        for (const view of [page, peer]) {
          await view.locator("#unlocked").waitFor({ state: "hidden" });
          assert.equal(await view.locator("#sign-out").isVisible(), false);
          assert.equal(await view.locator("#sign-in-link").isVisible(), false, "Sign-in offered before sign-out settled");
          assert.equal(await view.locator("#status").textContent(), "Signing out of openPass.");
        }
      } finally {
        release.resolve();
      }
      await (await response).finished();
      assert.equal(requests, 1);
      if (outcome === "interrupted") {
        assert.equal(await page.locator("#sign-in-link").isVisible(), false);
        await page.close();
        await peer.evaluate(() => window.releaseStore());
        await context.clock.fastForward(21_000);
        await peer.locator("#sign-in-link").waitFor();
        assert.equal(await peer.locator("#status").textContent(), "The vault is locked. Sign-out could not be confirmed.");
        assert.equal(await peer.locator("#unlocked").isVisible(), false);
        return;
      }
      if (outcome.endsWith("failure")) {
        assert.equal(await page.evaluate(() => window.offlineFault.triggered), true,
          "The simulated offline storage failure must reach the sign-out handler");
      }
      const message = {
        confirmed: "Signed out of openPass.",
        unconfirmed: "The vault is locked. The server did not confirm sign-out.",
        "storage failure": "The vault is locked. Offline browser storage could not be checked.",
        "combined failure": "The vault is locked. Sign-out could not be confirmed.",
      }[outcome];
      for (const view of [page, peer]) {
        await view.locator("#sign-in-link").waitFor();
        assert.equal(await view.locator("#status").textContent(), message);
      }
      assert.equal(await page.evaluate(() => document.activeElement.id), "sign-in-link");
      if (accepted) {
        await Promise.all([page, peer].map(async view => {
          await view.reload();
          await view.locator("#sign-in-link").waitFor();
          assert.equal(await view.locator("#unlocked").isVisible(), false);
          assert.equal(await view.locator("#locked").isVisible(), false);
        }));
      }
    });
  }
}

async function editBothVaults(personal, shared) {
  const marker = randomBytes(24).toString("base64url");
  await shared.click("#new-login");
  await shared.fill("#title", "Shared test");
  await shared.fill("#password", marker);
  await personal.bringToFront();
  await personal.click("#add");
  await personal.fill("#title", "Personal test");
  await personal.fill("#item-field-password", marker);
  await personal.click("#choose-vault");
  await personal.locator("#vaults-view[open]").waitFor();
  assert.ok(await shared.inputValue("#password") === marker);
  assert.ok(await personal.inputValue("#item-field-password") === marker);
}

test(engine + " locks both open vaults when the wall clock moves backwards during editing", {
  timeout: 45_000,
}, async t => {
  const { context, origin } = await signOutFixture(t);
  await context.clock.install();
  const initial = Date.now();
  await context.clock.setFixedTime(initial);
  const { personal, shared } = await openVaults(context, origin);
  await editBothVaults(personal, shared);
  const pages = [personal, shared];
  const focus = page => page.evaluate(() => window.dispatchEvent(new Event("focus")));
  for (const page of pages) {
    await focus(page);
    assert.ok(await page.isVisible("#unlocked"));
  }

  await context.clock.setFixedTime(initial - 2000);
  for (const page of pages) {
    await focus(page);
    assert.ok(await page.isVisible("#locked"));
    assert.equal(await page.isVisible("#unlocked"), false);
    assert.equal(await page.inputValue("#title"), "");
    assert.equal(await page.locator("dialog[open]").count(), 0);
  }
  assert.equal(await personal.locator("#item-field-password").count(), 0);
  assert.equal(await personal.textContent("#current-state"), "Locked");
  assert.equal(await shared.inputValue("#password"), "");

  await context.clock.setFixedTime(initial);
  assert.equal((await context.request.get(origin + "/v1/session")).status(), 200);
  for (const page of pages) {
    await focus(page);
    assert.ok(await page.isVisible("#locked"), "Correcting the clock must not unlock a vault");
  }
});

test(engine + " retires open Personal and Shared views after a fresh sign-in in another tab", {
  timeout: 45_000,
}, async t => {
  const { context, origin } = await signOutFixture(t);
  const replacement = await context.newPage();
  await replacement.goto(origin);
  await replacement.locator("#sign-in-link").waitFor();
  const { personal, shared } = await openVaults(context, origin);
  await editBothVaults(personal, shared);
  const before = await (await context.request.get(origin + "/v1/session")).json();
  await replacement.bringToFront();
  await replacement.click("#sign-in-link");
  await replacement.locator("#locked").waitFor();
  const after = await (await context.request.get(origin + "/v1/session")).json();
  assert.ok(after.csrf !== before.csrf, "Expected a separate sign-in");
  assert.deepEqual(after.account, before.account);
  for (const page of [personal, shared]) {
    await page.locator("#sign-in-link").waitFor();
    assert.equal(await page.isVisible("#unlocked"), false);
    assert.equal(await page.locator("dialog[open]").count(), 0);
    assert.equal(await page.inputValue("#title"), "");
  }
  assert.equal(await personal.locator("#item-field-password").count(), 0);
  assert.equal(await personal.textContent("#account-name"), "");
  assert.equal(await personal.isVisible("#current-vault"), false);
  assert.equal(await shared.inputValue("#password"), "");
  assert.equal(await shared.locator("#vault option").count(), 0);
  assert.ok((await (await context.request.get(origin + "/v1/session")).json()).csrf === after.csrf,
    "Clearing an old tab must preserve the new session");
  assert.equal(await replacement.isVisible("#locked"), true);
});

test(engine + " detects a replaced session on both vault checks without a tab notice", {
  timeout: 45_000,
}, async t => {
  const { context, origin } = await signOutFixture(t);
  await context.clock.install();
  const { personal, shared } = await openVaults(context, origin);
  // Finish a new provider sign-in without executing the landing page script.
  const before = await (await context.request.get(origin + "/v1/session")).json();
  assert.equal((await context.request.get(origin + "/auth/login")).status(), 200);
  const after = await (await context.request.get(origin + "/v1/session")).json();
  assert.ok(after.csrf !== before.csrf);
  const polls = [personal.waitForResponse(response => response.status() === 401 &&
    (response.url().endsWith("/v1/travel") ||
      /^\/v1\/vault\/[^/]+\/breach-monitoring$/.test(new URL(response.url()).pathname))),
  shared.waitForResponse("**/v1/shared-vaults/*")];
  await context.clock.fastForward(31_000);
  assert.deepEqual((await Promise.all(polls)).map(reply => reply.status()), [401, 401]);
  for (const page of [personal, shared]) {
    await page.locator("#sign-in-link").waitFor();
    assert.equal(await page.isVisible("#unlocked"), false);
  }
  assert.ok((await (await context.request.get(origin + "/v1/session")).json()).csrf === after.csrf);
});

for (const view of ["personal", "shared"]) {
  test(engine + " discards a late " + view + " session response after a fresh sign-in", {
    timeout: 45_000,
  }, async t => {
    const { context, origin } = await signOutFixture(t);
    const owner = await openPersonal(context, origin);
    const peer = await context.newPage();
    const read = await holdRequest(peer, origin + "/v1/session");
    await peer.goto(view === "shared" ? origin + "/shared/" : origin, { waitUntil: "commit" });
    const pending = await read.promise;
    const response = await pending.fetch();
    assert.equal(response.status(), 200);
    const replacement = await context.newPage();
    await replacement.goto(origin + "/auth/login");
    await replacement.locator("#locked").waitFor();
    await owner.locator("#sign-in-link").waitFor();
    await pending.fulfill({ response });
    await peer.locator("#sign-in-link").waitFor();
    await peer.evaluate(async path => { await import(path); },
      view === "shared" ? "/assets/shared-page.mjs" : "/assets/vault.mjs");
    assert.equal(await peer.isVisible("#locked"), false);
    assert.equal(await peer.isVisible("#unlocked"), false);
    assert.equal(await peer.locator("#vault option").count(), 0);
    assert.equal(await peer.locator("#account-name:not(:empty)").count(), 0);
    assert.equal((await context.request.get(origin + "/v1/session")).status(), 200);
  });
}

async function holdRequest(page, path) {
  const pending = Promise.withResolvers();
  await page.route(path, route => pending.resolve(route), { times: 1 });
  return pending;
}

async function assertSignOutState(page, finished) {
  const message = finished ? "Signed out of openPass." : "Signing out of openPass.";
  await page.getByText(message, { exact: true }).waitFor();
  assert.equal(await page.locator("#sign-in-link").isVisible(), finished);
  for (const id of ["sign-out", "locked", "unlocked"]) {
    assert.equal(await page.locator("#" + id).isVisible(), false, id + " visible during sign-out");
  }
}

for (const [view, path] of [
  ["personal", "/v1/session"], ["personal", "/v1/travel"], ["personal", "/v1/vault"],
  ["personal", "/v1/recovery-requests"], ["shared", "/v1/session"], ["shared", "/v1/vault-directory"],
]) {
  for (const timing of ["during", "after"]) {
    test(engine + " ignores " + view + " " + path + " received " + timing + " sign-out", {
      timeout: 45_000,
    }, async t => {
      const { context, origin } = await signOutFixture(t);
      const owner = await openPersonal(context, origin);
      const peer = await context.newPage();
      const opening = await holdRequest(peer, origin + path);
      await peer.goto(view === "shared" ? origin + "/shared/" : origin, { waitUntil: "commit" });
      const read = await opening.promise;
      // Capture the real signed-in response and delay only its delivery to the opening tab.
      const response = await read.fetch();
      assert.equal(response.status(), 200);
      const signingOut = await holdRequest(owner, origin + "/v1/sign-out");
      await owner.bringToFront();
      await owner.click("#account-button");
      await owner.locator("#sign-out").click();
      const post = await signingOut.promise;
      await assertSignOutState(peer, false);
      const finish = async () => {
        await post.continue();
        await assertSignOutState(owner, true);
        await assertSignOutState(peer, true);
      };
      if (timing === "after") await finish();
      await read.fulfill({ response });
      // Waiting for the module also waits for its top-level session initialization.
      const modulePath = view === "shared" ? "/assets/shared-page.mjs" : "/assets/vault.mjs";
      await peer.evaluate(async path => { await import(path); }, modulePath);
      await assertSignOutState(peer, timing === "after");
      if (timing === "during") await finish();
      assert.equal((await peer.request.get(origin + "/v1/session")).status(), 401);
    });
  }
}
