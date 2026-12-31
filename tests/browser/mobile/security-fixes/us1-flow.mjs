import assert from "node:assert/strict";
import { test } from "node:test";
import { openReviewPage } from "./review-browser.mjs";

test("P21 partial source and grant withdrawal never earn a fix", async () => {
  const { browser, page } = await openReviewPage();
  try {
    await page.evaluate(async () => {
      const asset = name => new URL(name + ".mjs", location.href).href;
      const [{ securityOverview }, { renderSecurityReview }] = await Promise.all([
        import(asset("security-overview")), import(asset("credential-health")),
      ]);
      const root = document.getElementById("review");
      const vaults = [
        { id: "personal", label: "Personal", unlocked: true, permitted: true },
        { id: "family", label: "Family", unlocked: true, permitted: true },
      ];
      const eligible = [{ vaultId: "personal", id: "a", type: "login" },
        { vaultId: "family", id: "b", type: "login" }];
      const findings = [{ vaultId: "personal", id: "a", title: "Personal login",
        flags: ["weak", "reused"], reuseMembers: eligible },
      { vaultId: "family", id: "b", title: "Private family login",
        flags: ["reused", "compromised"], reuseMembers: eligible }];
      const checkedAt = new Date("2026-12-30T12:00:00Z");
      const input = { vaults, eligible, findings, checkedAt,
        checkedCategories: ["compromised", "reused", "weak"] };
      window.render = (next, options) => {
        const overview = securityOverview(next);
        renderSecurityReview(root, overview, options);
        return overview;
      };
      window.input = input;
      window.initial = window.render(input);
    });
    const review = page.locator("#review");
    assert.match(await review.innerText(), /2 affected of 2 eligible logins/);
    await review.getByText("Reused passwords: 2", { exact: true }).waitFor();

    await page.evaluate(() => window.render(window.input,
      { incompleteReason: "the Family source stopped responding" }));
    assert.match(await review.innerText(), /Check incomplete.*no all-clear is available/);
    await review.getByText("Reused passwords: Earlier 2", { exact: true }).waitFor();

    const reduced = await page.evaluate(() => window.render({ ...window.input,
      vaults: [window.input.vaults[0], { ...window.input.vaults[1], permitted: false }],
    }));
    assert.equal(reduced.affected, 1);
    assert.equal(reduced.eligible, 1);
    assert.equal(reduced.counts.reused, 0);
    assert.equal(reduced.unavailableVaults, 1);
    assert.match(await review.innerText(), /1 vault is unavailable/);
    assert.match(await review.innerText(), /Changing access does not count as a fix/);
    assert.doesNotMatch(await review.innerText(), /Private family login|Family source/);
    await review.getByText("Reused passwords: 0", { exact: true }).waitFor();

    await page.evaluate(() => window.render({ ...window.input,
      vaults: [window.input.vaults[0], { ...window.input.vaults[1], permitted: false }],
      selectedVaultId: "family",
    }));
    assert.match(await review.innerText(), /selected vault is no longer available/);
    assert.doesNotMatch(await review.innerText(), /Personal login|Private family login|affected/);
  } finally {
    await browser.close();
  }
});
