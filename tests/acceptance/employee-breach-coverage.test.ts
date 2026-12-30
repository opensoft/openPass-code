import assert from "node:assert/strict";
import { test } from "node:test";
// @ts-expect-error Exercise the browser-only encrypted Employee receipt policy.
import { checkEmployeeCoverage, emptyEmployeeCoverage, recordEmployeeCoverage } from "../../src/human-vault/web/employee-breach-coverage.mjs";

const at = Date.parse("2026-12-29T12:00:00Z");
const fetchedAt = new Date(at).toISOString();

test("Employee coverage retains a prior complete audit through a partial attempt", () => {
  const first = recordEmployeeCoverage(emptyEmployeeCoverage(), {
    covered: 1, skipped: 0, held: 0, coveredDomains: ["example.test"], fetchedAt,
  }, at);
  assert.equal(first.lastAudit.complete, true);
  assert.equal(first.lastCompleteAudit, null);
  const partial = recordEmployeeCoverage(first, {
    covered: 0, skipped: 1, held: 0, coveredDomains: [], fetchedAt,
  }, at);
  assert.equal(partial.lastAudit.complete, false);
  assert.deepEqual(partial.lastCompleteAudit?.coveredDomains, ["example.test"]);
  assert.ok(Date.parse(partial.lastAudit.at) > Date.parse(partial.lastCompleteAudit.at));
  const recovered = recordEmployeeCoverage(partial, {
    covered: 1, skipped: 0, held: 0, coveredDomains: ["new.example"], fetchedAt,
  }, at);
  assert.equal(recovered.lastAudit.complete, true);
  assert.equal(recovered.lastCompleteAudit, null);
  assert.deepEqual(recovered.lastAudit.coveredDomains, ["new.example"]);
});

test("Employee coverage rejects false completion and overlarge or unordered scope", () => {
  const complete = recordEmployeeCoverage(emptyEmployeeCoverage(), {
    covered: 2, skipped: 0, held: 0, coveredDomains: ["a.example", "b.example"], fetchedAt,
  }, at);
  assert.throws(() => checkEmployeeCoverage({ ...complete,
    lastAudit: { ...complete.lastAudit, coveredDomains: ["b.example", "a.example"] },
  }), /Invalid Employee breach audit/);
  assert.throws(() => checkEmployeeCoverage({ ...complete,
    lastAudit: { ...complete.lastAudit, skipped: 1 },
  }), /Invalid Employee breach audit/);
  assert.throws(() => recordEmployeeCoverage(complete, {
    covered: 1001, skipped: 0, held: 0, coveredDomains: [], fetchedAt,
  }, at), /Invalid Employee audit outcome/);
});
