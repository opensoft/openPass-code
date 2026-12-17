import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { test } from "node:test";
import { chromium, firefox, webkit } from "playwright";
import { createDesktopVaultFixture } from "../fixtures/desktop-vault.mjs";
import { closeHttpsServer } from "../fixtures/oidc-issuer.ts";

const engine = process.env.OPENPASS_TEST_WALLET_BROWSER ?? "chromium";
assert.ok(["chromium", "msedge", "firefox", "webkit"].includes(engine));

async function signOutFixture(t) {
  const { origin, port, issuer, vault } = await createDesktopVaultFixture("sign-out", {});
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
  await personal.goto(origin);
  await personal.locator("#sign-in-link").click();
  const value = randomBytes(24).toString("base64url");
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
  ["personal", "/v1/recovery-requests"], ["shared", "/v1/session"], ["shared", "/v1/shared-vaults"],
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
