import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { chromium } from "playwright";

test("P21 review renders distinct accounts, coverage and safe actions", async () => {
  const browser = await chromium.launch(process.env.OPENPASS_TEST_BRAVE_PATH
    ? { executablePath: process.env.OPENPASS_TEST_BRAVE_PATH }
    : { channel: "chromium" });
  try {
    const page = await browser.newPage();
    await page.route("https://review.openpass.test/**", async route => {
      const path = new URL(route.request().url()).pathname;
      if (path === "/") {
        await route.fulfill({ contentType: "text/html", body: '<main id="review" aria-label="Security review"></main>' });
      } else if (/^\/[a-z-]+\.mjs$/.test(path)) {
        const body = await readFile(new URL("../../../../src/human-vault/web" + path, import.meta.url));
        await route.fulfill({ contentType: "text/javascript", body });
      } else {
        await route.fulfill({ status: 404, body: "" });
      }
    });
    await page.goto("https://review.openpass.test/");
    await page.evaluate(async () => {
      const [{ securityOverview }, { renderSecurityReview }] = await Promise.all([
        import("/security-overview.mjs"), import("/credential-health.mjs"),
      ]);
      const vaults = [
        { id: "personal", label: "Personal", unlocked: true, permitted: true },
        { id: "family", label: "Family", unlocked: true, permitted: true },
      ];
      const eligible = [
        { vaultId: "personal", id: "one", type: "login" },
        { vaultId: "family", id: "two", type: "login" },
        { vaultId: "personal", id: "three", type: "login" },
      ];
      const reuseMembers = eligible.slice(0, 2);
      const findings = [
        { vaultId: "personal", id: "one", title: "First account", flags: ["weak", "reused", "compromised"], reuseMembers },
        { vaultId: "family", id: "two", title: "Second account", flags: ["reused", "recovery"], reuseMembers },
        { vaultId: "personal", id: "three", title: "Third account", flags: ["missing2fa"] },
      ];
      const checkedAt = new Date("2026-12-30T12:00:00Z");
      const overview = securityOverview({ vaults, eligible, findings, checkedAt,
        checkedCategories: ["compromised", "reused", "weak", "missingTwoFactor", "recoveryReadiness"] });
      const root = document.getElementById("review");
      window.actions = [];
      window.render = (value, options = {}) => renderSecurityReview(root, value, {
        onReview: row => window.actions.push(["review", row.vaultId, row.id]),
        onCategory: category => window.actions.push(["category", category]),
        onRetry: () => window.actions.push(["retry"]),
        ...options,
      });
      window.overview = overview;
      window.vaults = vaults;
      window.eligible = eligible;
      window.findings = findings;
      window.checkedAt = checkedAt;
      window.securityOverview = securityOverview;
      window.render(overview);
    });
    const review = page.locator("#review");
    assert.match(await review.innerText(), /Scope: Personal, Family/);
    assert.match(await review.innerText(), /Last completed check:/);
    assert.match(await review.innerText(), /3 affected of 3 eligible logins/);
    for (const group of ["Compromised passwords: 1", "Reused passwords: 2", "Weak passwords: 1",
      "Missing two-factor protection: 1", "Recovery readiness: 1"]) {
      await review.getByText(group, { exact: true }).waitFor();
    }
    await review.getByRole("button", { name: "Review First account" }).click();
    await review.getByRole("button", { name: "Review reused passwords" }).click();
    assert.deepEqual(await page.evaluate(() => window.actions),
      [["review", "personal", "one"], ["category", "reused"]]);

    await page.evaluate(() => window.render(window.securityOverview({
      vaults: window.vaults, eligible: window.eligible, findings: [], checkedAt: window.checkedAt,
    })));
    assert.match(await review.innerText(), /No findings in completed categories/);
    await review.getByText("Compromised passwords: Not checked", { exact: true }).waitFor();
    assert.equal(await review.getByRole("button", { name: /Review/ }).count(), 0);

    await page.evaluate(() => window.render(window.overview, { incompleteReason: "source interrupted" }));
    assert.match(await review.innerText(), /Check incomplete.*no all-clear is available/);
    assert.match(await review.innerText(), /Reason: source interrupted/);
    await review.getByText("Reused passwords: Earlier 2", { exact: true }).waitFor();
    assert.equal(await review.getByRole("button", { name: /Review/ }).count(), 0);
    await review.getByRole("button", { name: "Retry security check" }).click();
    assert.deepEqual(await page.evaluate(() => window.actions.at(-1)), ["retry"]);

    await page.evaluate(() => window.render({ state: "selected-unavailable" }));
    assert.match(await review.innerText(), /selected vault is no longer available/);
    assert.doesNotMatch(await review.innerText(), /First account|Second account|Third account|affected|Earlier/);
    assert.equal(await review.getByRole("button").count(), 0);
  } finally {
    await browser.close();
  }
});
