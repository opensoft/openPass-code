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

test("P21 priority action follows the selected authorized vault scope", async () => {
  const { browser, page } = await openReviewPage();
  try {
    await page.evaluate(async () => {
      const asset = name => new URL(name + ".mjs", location.href).href;
      const [{ securityOverview }, { renderSecurityReview }] = await Promise.all([
        import(asset("security-overview")), import(asset("credential-health")),
      ]);
      const input = {
        vaults: [{ id: "personal", label: "Personal", unlocked: true, permitted: true },
          { id: "employee:studio", label: "Employee · studio", unlocked: true, permitted: true }],
        eligible: [{ vaultId: "personal", id: "personal-login", type: "login" },
          { vaultId: "employee:studio", id: "work-login", type: "login" }],
        findings: [{ vaultId: "personal", id: "personal-login", title: "Personal login", flags: ["weak"] },
          { vaultId: "employee:studio", id: "work-login", title: "Work login", flags: ["compromised"] }],
        checkedAt: new Date("2026-12-30T12:00:00Z"), checkedCategories: ["compromised", "weak"],
      };
      window.selected = [];
      window.showScope = selectedVaultId => renderSecurityReview(document.getElementById("review"),
        securityOverview({ ...input, selectedVaultId }), { onReview: row => window.selected.push(row.id) });
      window.showScope(null);
    });
    await page.getByRole("button", { name: "Review Work login in Employee · studio for account not supplied", exact: true }).click();
    assert.deepEqual(await page.evaluate(() => window.selected), ["work-login"]);
    await page.evaluate(() => window.showScope("personal"));
    await page.getByRole("button", { name: "Review Personal login in Personal for account not supplied", exact: true }).click();
    assert.deepEqual(await page.evaluate(() => window.selected), ["work-login", "personal-login"]);
    assert.equal(await page.getByRole("button", { name: "Review Work login in Employee · studio for account not supplied", exact: true }).count(), 0);
  } finally {
    await browser.close();
  }
});

test("P21 combined scan discards a grant withdrawn during decryption", async () => {
  const { browser, page } = await openReviewPage();
  try {
    const result = await page.evaluate(async () => {
      const asset = name => new URL(name + ".mjs", location.href).href;
      const [{ inspectReviewSources, ReviewSourceChanged }, { securityOverview }] = await Promise.all([
        import(asset("security-review-sources")), import(asset("security-overview")),
      ]);
      let familyPermitted = true;
      let familyChecks = 0;
      const password = "same-secret-longer-2026";
      const source = (id, title, verify) => ({
        id,
        verify,
        read: async () => [{ id: "same-id", version: 1,
          summary: { type: "login", title, website: "https://example.test" } }],
        revisions: async () => [{ id: "same-id", version: 1 }],
        revisionOf: row => String(row.version),
        open: async () => ({ password }),
      });
      const personal = source("personal", "Personal login", async () => true);
      const family = source("family", "Family login", async () => {
        familyChecks++;
        return familyPermitted;
      });
      const active = () => true;
      const combined = await inspectReviewSources([personal, family], null, active);
      const vaults = [{ id: "personal", label: "Personal", unlocked: true, permitted: true },
        { id: "family", label: "Family", unlocked: true, permitted: true }];
      const eligible = combined.entries.map(entry => ({ id: entry.id, vaultId: entry.vaultId, type: "login" }));
      const before = securityOverview({ vaults, eligible, findings: combined.findings,
        checkedAt: new Date("2026-12-30T12:00:00Z") });
      familyPermitted = false;
      let discarded = false;
      try {
        await inspectReviewSources([personal, family], null, active);
      } catch (error) {
        discarded = error instanceof ReviewSourceChanged;
      }
      // The source can also disappear after read and decryption but before
      // publication. Its second verification must discard the candidate.
      familyPermitted = true;
      familyChecks = 0;
      const withdrawnMidScan = source("family", "Family login", async () => {
        familyChecks++;
        return familyChecks === 1;
      });
      let lateDiscarded = false;
      try {
        await inspectReviewSources([personal, withdrawnMidScan], null, active);
      } catch (error) {
        lateDiscarded = error instanceof ReviewSourceChanged;
      }
      const personalOnly = await inspectReviewSources([personal], null, active);
      const after = securityOverview({ vaults: [vaults[0], { ...vaults[1], permitted: false }],
        eligible: personalOnly.entries.map(entry => ({ id: entry.id, vaultId: entry.vaultId, type: "login" })),
        findings: personalOnly.findings, checkedAt: new Date("2026-12-30T12:01:00Z") });
      return { before: { affected: before.affected, reused: before.counts.reused },
        discarded, lateDiscarded,
        after: { affected: after.affected, reused: after.counts.reused,
          unavailable: after.unavailableVaults, rows: after.rows.map(row => row.title) } };
    });
    assert.deepEqual(result.before, { affected: 2, reused: 2 });
    assert.equal(result.discarded, true);
    assert.equal(result.lateDiscarded, true);
    assert.deepEqual(result.after, { affected: 0, reused: 0, unavailable: 1, rows: [] },
      "Lost access removes cross-vault reuse without counting a fix");
  } finally {
    await browser.close();
  }
});

test("P21 combined scan discards changed items, audience and removed logins", async () => {
  const { browser, page } = await openReviewPage();
  try {
    const result = await page.evaluate(async () => {
      const { inspectReviewSources, ReviewSourceChanged } = await import(
        new URL("security-review-sources.mjs", location.href).href);
      let current = [{ id: "login", version: 1, audience: "group-a" }];
      const source = {
        id: "personal", verify: async () => true,
        read: async () => [{ ...current[0], summary: { type: "login", title: "Changed login" } }],
        revisions: async () => current,
        revisionOf: row => JSON.stringify([row.version, row.audience]),
        open: async () => {
          current = [{ id: "login", version: 2, audience: "group-a" }];
          return { password: "a-long-test-password" };
        },
      };
      const discarded = async () => {
        try {
          await inspectReviewSources([source], null, () => true);
          return false;
        } catch (error) {
          return error instanceof ReviewSourceChanged;
        }
      };
      const revised = await discarded();
      current = [{ id: "login", version: 1, audience: "group-a" }];
      source.open = async () => {
        current = [];
        return { password: "a-long-test-password" };
      };
      const removed = await discarded();
      current = [{ id: "login", version: 1, audience: "group-a" }];
      source.open = async () => {
        current = [{ id: "login", version: 1, audience: "group-b" }];
        return { password: "a-long-test-password" };
      };
      const audienceChanged = await discarded();
      return { revised, removed, audienceChanged };
    });
    assert.deepEqual(result, { revised: true, removed: true, audienceChanged: true });
  } finally {
    await browser.close();
  }
});
