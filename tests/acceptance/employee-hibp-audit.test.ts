import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { test } from "node:test";
import { employeeFixture } from "../fixtures/employee.ts";
// @ts-expect-error Exercise the browser-only Employee audit against a disposable HTTPS service.
import { runManualEmployeeHibpAudit } from "../../src/human-vault/web/employee-hibp-audit.mjs";
// @ts-expect-error Exercise the production Employee encryption and scope binding.
import { employeeIncidentVault, openEmployeeCoverage, openWorkIncident, sealWork } from "../../src/human-vault/web/employee-crypto.mjs";

const now = Date.parse("2026-12-29T12:00:00Z");
const origin = "https://openpass.example.test";
const breach = { Name: "Example", Title: "Example Service", Domain: "example.test",
  BreachDate: "2024-01-02", AddedDate: "2024-02-03T10:20:30Z",
  ModifiedDate: "2025-03-04T11:22:33Z", DataClasses: ["Passwords"],
  IsVerified: true, IsFabricated: false, IsSensitive: false, IsRetired: false,
  IsSpamList: false, IsMalware: false, IsStealerLog: false };
const login = (website: string) => ({ title: "Synthetic work login", website,
  username: "synthetic@example.test", password: "synthetic-work-secret", attachment: null });

function snapshotCache() {
  const data = new Map<string, Response>();
  return { open: async () => ({
    match: async (url: string) => data.get(url)?.clone(),
    put: async (url: string, response: Response) => { data.set(url, response.clone()); },
  }) };
}

test("manual Employee audit writes separate encrypted company and item cases without sending saved sites", async t => {
  const { signIn, db } = await employeeFixture(t);
  const alice = await signIn("alice", "studio");
  const other = await signIn("alice", "other");
  const bob = await signIn("bob", "studio");
  const studio = await alice.act("unlock");
  const otherAccess = await other.act("unlock");
  await bob.act("unlock");
  const first = randomUUID();
  const second = randomUUID();
  const ignored = randomUUID();
  const otherItem = randomUUID();
  for (const [id, website] of [[first, "https://example.test/a"],
    [second, "https://example.test/b"], [ignored, "http://example.test/"]] as const) {
    await alice.act("save", { item: id, generation: 0,
      sealed: await sealWork(studio, id, 1, login(website)) });
  }
  await other.act("save", { item: otherItem, generation: 0,
    sealed: await sealWork(otherAccess, otherItem, 1, login("https://example.test/other")) });
  const storage = snapshotCache();
  const calls: string[] = [];
  const fetcher = async (url: string, options: RequestInit) => {
    calls.push(JSON.stringify([url, options]));
    return new Response(JSON.stringify([breach]), { headers: { "content-type": "application/json" } });
  };
  const run = (call: typeof alice.act, access: typeof studio) => runManualEmployeeHibpAudit({
    call, access, active: () => true, storage, origin, now, fetcher,
  });
  const initial = await run(alice.act, studio);
  assert.deepEqual(initial && [initial.covered, initial.skipped, initial.changed, initial.total], [2, 1, 2, 2]);
  assert.equal(initial?.coverageVersion, 1, "foreground progress binds to the saved receipt");
  assert.deepEqual(initial?.coveredDomains, ["example.test"]);
  const firstCoverage = await alice.act("coverage");
  assert.equal(firstCoverage.version, 1);
  const statusOnly = await signIn("alice", "studio");
  const currentHead = await statusOnly.act("coveragehead");
  assert.equal(currentHead.present, true);
  assert.equal(currentHead.current, true);
  assert.equal(currentHead.writable, true);
  assert.equal(currentHead.version, 1);
  assert.equal(currentHead.digest, firstCoverage.digest);
  assert.equal("complete" in currentHead, false, "scope metadata cannot claim encrypted audit completion");
  assert.equal(JSON.stringify(currentHead).includes("example.test"), false);
  const firstPolicy = await openEmployeeCoverage(studio.scope, studio.principal,
    firstCoverage.version, firstCoverage.digest, firstCoverage.sealed, firstCoverage.key);
  assert.equal(firstPolicy.lastAudit.complete, false, "the non-HTTPS item keeps this company audit incomplete");
  assert.deepEqual(firstPolicy.lastAudit.coveredDomains, ["example.test"]);
  await assert.rejects(openEmployeeCoverage(otherAccess.scope, studio.principal,
    firstCoverage.version, firstCoverage.digest, firstCoverage.sealed, firstCoverage.key));
  assert.equal(calls.length, 1);
  for (const term of ["example.test/a", "synthetic@example.test", "synthetic-work-secret"]) {
    assert.equal(calls.join(" ").includes(term), false);
  }
  const cases = (await alice.act("incidentlist")).cases;
  assert.equal(cases.length, 2);
  assert.deepEqual(new Set(cases.map((row: { item: string }) => row.item)), new Set([first, second]));
  for (const row of cases) {
    const opened = await openWorkIncident(studio.scope, row.item, row.id, row.version, row.sealed, row.key);
    assert.equal(opened.vaultId, employeeIncidentVault(studio.scope, row.item));
    assert.deepEqual(opened.matches.map((match: { itemId: string }) => match.itemId), [row.item]);
  }
  assert.equal((await run(alice.act, studio))?.changed, 0);
  assert.equal(calls.length, 1);
  assert.deepEqual((await other.act("incidentlist")).cases, []);
  assert.equal((await run(other.act, otherAccess))?.changed, 1);
  assert.equal((await other.act("incidentlist")).cases.length, 1);
  assert.notEqual((await other.act("incidentlist")).cases[0].sealed.data, cases[0].sealed.data);

  await alice.act("grant", { item: first, generation: 1, recipient: "user:bob", role: "viewer" });
  assert.equal((await statusOnly.act("coveragehead")).current, false,
    "a changed effective audience invalidates an unopened company receipt");
  assert.equal((await bob.act("incidentlist")).cases.length, 1);
  assert.deepEqual(await run(bob.act, await bob.act("unlock")),
    { covered: 0, skipped: 1, changed: 0, held: 0, total: 0, coveredDomains: [],
      fetchedAt: new Date(now).toISOString(), source: "Have I Been Pwned", coverageVersion: 1 });
  assert.equal((await bob.act("coverage")).stale, undefined);
  assert.equal((await bob.act("coveragehead")).writable, false,
    "reader-only company access cannot complete an account-wide audit");
  await alice.act("grant", { item: first, generation: 2, recipient: "user:bob", role: "remove" });
  assert.deepEqual((await bob.act("incidentlist")).cases, []);
  const staleCoverage = await bob.act("coverage");
  assert.equal(staleCoverage.stale, true);
  assert.equal(staleCoverage.key, undefined, "changed item grants cannot release old covered domains");
  const stored = JSON.stringify(db.prepare("SELECT * FROM employee_incidents").all());
  assert.equal(stored.includes("synthetic-work-secret"), false);
  assert.equal(stored.includes("example.test"), false);
  const coverageStored = JSON.stringify(db.prepare("SELECT * FROM employee_breach_coverage").all());
  assert.equal(coverageStored.includes("example.test"), false);
  assert.equal(coverageStored.includes("synthetic-work-secret"), false);
});

test("Employee audit refuses a final receipt if a new authorized login arrives during persistence", async t => {
  const { signIn } = await employeeFixture(t);
  const alice = await signIn("alice");
  const access = await alice.act("unlock");
  const first = randomUUID();
  await alice.act("save", { item: first, generation: 0,
    sealed: await sealWork(access, first, 1, login("https://example.test/first")) });
  const late = randomUUID();
  let intercepted = false;
  const call = async (action: string, details: object = {}) => {
    if (action === "coveragewrite" && !intercepted) {
      intercepted = true;
      await alice.act("save", { item: late, generation: 0,
        sealed: await sealWork(access, late, 1, login("https://example.test/late")) });
    }
    return alice.act(action, details);
  };
  await assert.rejects(runManualEmployeeHibpAudit({ call, access,
    active: () => true, storage: snapshotCache(), origin, now,
    fetcher: async () => new Response(JSON.stringify([breach]), {
      headers: { "content-type": "application/json" },
    }),
  }), /409/);
  assert.equal(intercepted, true);
  assert.equal(await alice.act("coverage"), null);
});

test("Employee audit cannot complete when inventory changes during fetch or persistence", async t => {
  const { signIn } = await employeeFixture(t);
  const alice = await signIn("alice");
  const access = await alice.act("unlock");
  const item = randomUUID();
  await alice.act("save", { item, generation: 0,
    sealed: await sealWork(access, item, 1, login("https://example.test/login")) });
  await assert.rejects(runManualEmployeeHibpAudit({ call: alice.act, access,
    active: () => true, storage: snapshotCache(), origin, now,
    fetcher: async () => {
      await alice.act("save", { item, generation: 1,
        sealed: await sealWork(access, item, 2, login("https://changed.test/login")) });
      return new Response(JSON.stringify([breach]), { headers: { "content-type": "application/json" } });
    },
  }), /access changed/);
  assert.deepEqual((await alice.act("incidentlist")).cases, []);
  const added = randomUUID();
  await assert.rejects(runManualEmployeeHibpAudit({ call: alice.act, access,
    active: () => true, storage: snapshotCache(), origin, now,
    fetcher: async () => {
      await alice.act("save", { item: added, generation: 0,
        sealed: await sealWork(access, added, 1, login("https://example.test/new")) });
      return new Response(JSON.stringify([breach]), { headers: { "content-type": "application/json" } });
    },
  }), /access changed/, "a newly added Employee login invalidates a claimed full audit");
  assert.deepEqual((await alice.act("incidentlist")).cases, []);
  const late = randomUUID();
  let addedDuringWrite = false;
  const call = async (action: string, details: object = {}) => {
    const result = await alice.act(action, details);
    if (action === "incidentwrite" && !addedDuringWrite) {
      addedDuringWrite = true;
      await alice.act("save", { item: late, generation: 0,
        sealed: await sealWork(access, late, 1, login("https://example.test/late")) });
    }
    return result;
  };
  await assert.rejects(runManualEmployeeHibpAudit({ call, access,
    active: () => true, storage: snapshotCache(), origin, now,
    fetcher: async () => new Response(JSON.stringify([breach]), {
      headers: { "content-type": "application/json" },
    }),
  }), /access changed/);
  assert.equal(addedDuringWrite, true);
  assert.equal((await alice.act("incidentlist")).cases.length, 1,
    "the partial encrypted case remains for retry, without an audit-complete result");
});

for (const change of ["add", "remove"]) test("Employee audit cannot write after a grant " +
  change + " during catalog fetch", async t => {
  const { signIn } = await employeeFixture(t);
  const alice = await signIn("alice", "studio");
  const access = await alice.act("unlock");
  const item = randomUUID();
  await alice.act("save", { item, generation: 0,
    sealed: await sealWork(access, item, 1, login("https://example.test/login")) });
  if (change === "remove") {
    await alice.act("grant", { item, generation: 1, recipient: "user:bob", role: "viewer" });
  }
  let changed = false;
  await assert.rejects(runManualEmployeeHibpAudit({ call: alice.act, access,
    active: () => true, storage: snapshotCache(), origin, now,
    fetcher: async () => {
      await alice.act("grant", { item, generation: change === "remove" ? 2 : 1,
        recipient: "user:bob", role: change === "remove" ? "remove" : "viewer" });
      changed = true;
      return new Response(JSON.stringify([breach]), { headers: { "content-type": "application/json" } });
    },
  }), /access changed/);
  assert.equal(changed, true);
  assert.deepEqual((await alice.act("incidentlist")).cases, []);
  assert.equal(await alice.act("coverage"), null);
  if (change === "remove") {
    const bob = await signIn("bob", "studio");
    await bob.act("list", {}, 403);
  }
});
