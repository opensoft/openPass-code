import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { chromium } from "playwright";

test("P21 partial source and grant withdrawal never earn a fix", async () => {
  const browser = await chromium.launch({ channel: "chromium" });
  try {
    const page = await browser.newPage();
    await page.route("https://review.openpass.test/**", async route => {
      const path = new URL(route.request().url()).pathname;
      if (path === "/") {
        await route.fulfill({ contentType: "text/html", body: '<main id="review"></main>' });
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
