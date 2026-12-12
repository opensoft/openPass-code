import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { chromium, firefox } from "playwright";
import { oidcPilot } from "../fixtures/oidc.ts";

const engine = process.env.OPENPASS_TEST_OPERATOR_BROWSER ?? "chromium";
assert.ok(["chromium", "firefox"].includes(engine));

test(`${engine} operator writes retain the vault origin without disclosing the page URL`, { timeout: 60_000 }, async t => {
  const pilot = await oidcPilot();
  t.after(pilot.close);
  pilot.issuer.setInteractiveAuthorization(true);
  const browser = await (engine === "firefox" ? firefox.launch() : chromium.launch({ channel: "chromium" }));
  t.after(() => browser.close());
  const page = await browser.newPage({ ignoreHTTPSErrors: true });
  page.setDefaultTimeout(10_000);
  const path = "/v1/operator/items";
  const vaultDocument = page.waitForResponse(r => r.url() === pilot.origin + "/");
  await page.goto(pilot.origin + "/auth/login");
  await page.getByRole("link", { name: "Continue as disposable operator" }).click();
  await page.locator("#enroll").waitFor();
  const response = await vaultDocument;
  assert.equal(await response.headerValue("referrer-policy"), "no-referrer");
  await page.getByText("No credentials enrolled.", { exact: true }).waitFor();
  await page.evaluate(() => history.replaceState(null, "", "/?fixture=private"));

  async function submit(button, suffix, expected, notice) {
    const [result] = await Promise.all([
      page.waitForResponse(r => r.request().method() === "POST" && r.url() === pilot.origin + path + suffix),
      button.click(),
    ]);
    assert.equal(result.status(), expected, `Unexpected response for ${suffix || "enrollment"}`);
    assert.equal(await result.request().headerValue("origin"), pilot.origin);
    assert.equal(await result.request().headerValue("referer"), pilot.origin + "/");
    await page.getByText(notice, { exact: true }).waitFor();
    return result.json();
  }

  await page.locator("#label").fill("Disposable credential");
  await page.locator("#secret").fill(pilot.secret);
  const item = await submit(page.locator("#enroll button"), "", 201, "Credential enrolled.");
  assert.equal(item.status, "active");
  assert.equal(await page.locator("#secret").inputValue(), "");
  const itemPath = "/" + item.item_id;
  const issuerGrantId = randomUUID();
  pilot.grants.set(issuerGrantId, await pilot.identities.signGrant({
    issuerGrantId, itemId: item.item_id, destination: pilot.upstream.destination,
  }));
  await page.locator("#issuer-reference").fill(issuerGrantId);
  const grant = await submit(page.locator("#assign-button"), itemPath + "/grants", 201, "Grant assigned.");
  assert.equal(grant.status, "active");

  const replacement = randomUUID();
  pilot.upstream.allowToken(replacement);
  await page.locator("#replacement").fill(replacement);
  const rotated = await submit(page.locator("#rotate-button"), itemPath + "/rotations", 200, "Replacement activated.");
  assert.notEqual(rotated.active_version_id, item.active_version_id);
  assert.equal(await page.locator("#replacement").inputValue(), "");

  page.once("dialog", dialog => dialog.accept());
  const revoked = await submit(page.getByRole("button", { name: "Revoke grant " + grant.grant_id }),
    itemPath + "/grants/" + grant.grant_id + "/revoke", 200, "Grant revoked.");
  assert.equal(revoked.status, "revoked");
  page.once("dialog", dialog => dialog.accept());
  const disabled = await submit(page.locator("#disable-item"), itemPath + "/disable", 200, "Credential disabled.");
  assert.equal(disabled.status, "disabled");
  assert.equal(pilot.custody.writeAttempts.length, 2);
  assert.equal(pilot.custody.readAttempts.length, 2);
  assert.equal(pilot.upstream.attempts.length, 2);
});
