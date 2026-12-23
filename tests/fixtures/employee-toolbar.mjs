import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";

const secret = () => randomBytes(24).toString("base64url");

export async function verifyEmployeeToolbar({
  company: { fixture, action }, vaultPage, site, worker, waitFor, openToolbar, approveExactOrigin,
  closePopup, openCaptureReview, chooseFromToolbar, openNativeFieldPicker, clickInlineSuggestion,
  invokeToolbar, attachPopup, popupTarget, assertUnfilled, expectFilled, log,
}) {
  const revisions = () => fixture.db.prepare(
    "SELECT id, revision, scope FROM employee_history ORDER BY rowid"
  ).all();
  const popupTitle = popup => popup.evaluate(() => document.querySelector("#destination").textContent);
  const writes = [];
  vaultPage.on("request", request => {
    if (["/v1/employee/confirm", "/v1/employee/save"].includes(new URL(request.url()).pathname)) {
      writes.push(request.postDataJSON().company);
    }
  });

  const hasReturn = () => worker.evaluate(async () =>
    Boolean((await chrome.storage.session.get("personalUnlockReturn")).personalUnlockReturn));

  async function startLockedReturn() {
    await vaultPage.bringToFront();
    await vaultPage.click("#lock");
    await vaultPage.locator("#locked").waitFor();
    await invokeToolbar();
    const locked = await attachPopup();
    await waitFor(() => locked.state(), state => state.vaultState === "Vault locked", "Lock did not reach toolbar");
    assert.equal(await popupTitle(locked), "other · Employee");
    await locked.click("#start").catch(async error => { if (await popupTarget()) throw error; });
    await waitFor(hasReturn, Boolean, "Unlock did not bind a pending return to the selected company tab");
    await vaultPage.waitForFunction(() => document.visibilityState === "visible");
    await assertUnfilled();
  }

  async function withdrawWhileSearching() {
    const owner = await fixture.signIn("outside", "other");
    await owner.act("unlock");
    const search = await openToolbar();
    await search.click("#search-all");
    const count = () => search.evaluate(() => document.querySelectorAll("#directory-items button").length);
    await waitFor(count, value => value === 1, "Expected one work search result before withdrawal");
    await owner.act("depart", { reason: "departure", subject: "alice" });
    await waitFor(count, value => value === 0, "A withdrawn company's search results remained visible");
    assert.equal((await search.state()).vaultState, "Vault locked");
    await closePopup(search);
    await assertUnfilled();
  }

  async function selectCompany(name, verifyReturn = false) {
    await vaultPage.bringToFront();
    const chooser = vaultPage.locator("#vaults-view");
    if (!await chooser.isVisible()) {
      if (await vaultPage.locator("#account-button").count()) await vaultPage.click("#account-button");
      await vaultPage.click("#vaults-button");
    }
    await chooser.getByRole("button", { name: new RegExp("Employee · " + name) }).click();
    await vaultPage.waitForURL(fixture.origin + "/employee/#company=" + name);
    await vaultPage.locator("#locked").waitFor();
    await vaultPage.click("#unlock");
    await vaultPage.locator("#work").waitFor();
    if (verifyReturn) {
      await waitFor(hasReturn, active => !active, "Changing companies must discard the return target");
      assert.equal(await vaultPage.evaluate(() => document.visibilityState), "visible");
      await assertUnfilled();
    }
    await site.bringToFront();
    await site.reload();
  }

  async function review(name, password, previous) {
    const popup = await openCaptureReview(password, previous ? "Update login" : "Save login");
    assert.equal(await popupTitle(popup), name + " · Employee");
    const detail = await popup.evaluate(() => ({
      notice: document.querySelector("#ownership").innerText,
      options: document.querySelector("#item").options.length,
    }));
    assert.ok(detail.notice.includes(name + " owns this Employee login."));
    assert.match(detail.notice, /Only you have ordinary access.*recover and transfer/);
    assert.equal(detail.options, previous ? 2 : 1, "Only that company's update candidate is eligible");
    return popup;
  }

  async function confirm(name, password, previous) {
    const before = revisions().length;
    const popup = await review(name, password, previous);
    assert.equal(writes.length, before);
    const response = vaultPage.waitForResponse(r => r.url() === fixture.origin + "/v1/employee/confirm");
    await popup.click("#save");
    const result = await response;
    assert.equal(result.status(), 200);
    assert.equal((await result.json()).revision, previous + 1);
    await waitFor(() => popup.state(), state => state.feedback === (previous ? "Login updated." : "Login saved."),
      "The native popup must acknowledge the confirmed company revision");
    await closePopup(popup);
    assert.equal(revisions().length, before + 1);
    assert.equal(writes.length, before + 1);
    assert.equal(writes.at(-1), name);
    await site.reload();
  }

  async function proveSelection(name, password, inline) {
    const popup = inline ? await openNativeFieldPicker(clickInlineSuggestion) : await chooseFromToolbar();
    assert.equal(await popupTitle(popup), name + " · Employee");
    assert.equal(await popup.evaluate(() => document.querySelectorAll("#fill-items input").length), 1);
    await assertUnfilled();
    await popup.click("#fill");
    await expectFilled(popup, password);
    await closePopup(popup);
    await site.reload();
    const search = await openToolbar();
    await search.click("#search-all");
    await waitFor(() => search.evaluate(() => document.querySelector("#result-count").textContent),
      result => result === "1 item in " + name + " · Employee", "Search crossed the selected organization");
    await search.send("Input.insertText", { text: "no-such-company-login" });
    assert.equal(await search.evaluate(() => document.querySelectorAll("#directory-items button").length), 0);
    await search.evaluate(() => {
      const query = document.querySelector("#query");
      query.value = "";
      query.dispatchEvent(new Event("input"));
    });
    const id = await search.evaluate(() => document.querySelector("#directory-items button")?.dataset.item);
    assert.equal(id, revisions()[name === "studio" ? 0 : 2].id);
    assert.equal(await search.evaluate(() => Boolean(document.querySelector("#fill").getClientRects().length)), false);
    await assertUnfilled();
    await closePopup(search);
  }

  const approval = await openToolbar();
  assert.equal(await popupTitle(approval), "Personal");
  await approveExactOrigin(approval);
  await closePopup(approval);
  await selectCompany("studio");
  const first = secret();
  const second = secret();
  await confirm("studio", secret(), 0);
  await confirm("studio", first, 1);
  const abandoned = await review("studio", secret(), 2);
  await abandoned.click("#choose-vault").catch(async error => { if (await popupTarget()) throw error; });
  await vaultPage.locator("#vaults-view").waitFor();
  await selectCompany("other");
  assert.equal(revisions().length, 2);
  await confirm("other", second, 0);
  const baseline = revisions();
  assert.deepEqual(baseline.map(entry => entry.revision), [1, 2, 1]);
  assert.equal(baseline[0].id, baseline[1].id);
  assert.notEqual(baseline[0].scope, baseline[2].scope);
  await proveSelection("other", second, true);
  if (action === "fill") {
    const pending = await chooseFromToolbar();
    await pending.click("#choose-vault").catch(async error => { if (await popupTarget()) throw error; });
    await vaultPage.locator("#vaults-view").waitFor();
    await assertUnfilled();
    await selectCompany("studio");
    await assertUnfilled();
    await selectCompany("other");
    await startLockedReturn();
    await selectCompany("studio", true);
    await selectCompany("other");
    await withdrawWhileSearching();
    await selectCompany("studio");
    log("Changing companies discarded a pending picker and return. Withdrawal cleared open search results.");
  } else {
    await startLockedReturn();
    const owner = await fixture.signIn("outside", "other");
    await owner.act("unlock");
    await owner.act("depart", { reason: "departure", subject: "alice" });
    await vaultPage.click("#unlock");
    await waitFor(hasReturn, value => !value, "Withdrawal did not abandon the pending return");
    assert.equal(await vaultPage.isVisible("#work"), false);
    assert.equal(await vaultPage.evaluate(() => document.visibilityState), "visible");
    await assertUnfilled();
    await selectCompany("studio");
    log("Loss of authorization cleared the pending return without changing tabs.");
  }
  await proveSelection("studio", first, false);
  log("Two companies and Personal used the same account and origin. Single confirmations, scoped search and exact fills passed.");

  const owner = await fixture.signIn("super");
  await owner.act("unlock");
  const stale = action === "fill" ? await chooseFromToolbar() : await review("studio", secret(), 2);
  await owner.act("depart", { reason: "departure", subject: "alice" });
  await stale.click(action === "fill" ? "#fill" : "#save", { optional: true });
  await waitFor(() => stale.state(), state => state.vaultState === "Vault locked" && !state.picker && !state.fill,
    "Withdrawal must clear the company selection and keep the vault locked");
  assert.equal(await stale.evaluate(() => document.querySelector("#confirmation").hidden), true);
  assert.deepEqual(revisions(), baseline);
  assert.deepEqual(writes, ["studio", "studio", "other"]);
  assert.equal(fixture.db.prepare("SELECT COUNT(*) AS count FROM employee_events WHERE outcome='released'").get().count,
    3, "Only the one update and two confirmed fills require item keys");
  assert.ok(fixture.db.prepare("SELECT 1 FROM employee_events WHERE outcome='summarized'").get());
  if (action === "fill") await assertUnfilled();
  await closePopup(stale);
  log("Withdrawing the selected company prevented the pending " + action + " and left both histories intact.");
}
