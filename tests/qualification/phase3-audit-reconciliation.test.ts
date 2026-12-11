import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { createKeyVaultCustody } from "../../src/custody/key-vault.ts";
import { admitUse } from "../../src/policy/admit-use.ts";
import { reconcilePilotAudit } from "../../src/staging/audit-reconciliation.ts";
import { STAGING_DESTINATION, STAGING_OPERATION } from "../../src/staging/profile.ts";
import { openStore } from "../../src/storage/store.ts";
import { finishUse } from "../../src/storage/uses.ts";
import { activateVersion, recordBackendVersion, stageVersion } from "../../src/storage/versions.ts";

test("Phase 3 audit distinguishes delayed custody from an interrupted admission after restart", async t => {
  const directory = mkdtempSync(join(tmpdir(), "openpass-audit-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const database = join(directory, "broker.sqlite");
  const projection = join(directory, "custody.json");
  const cli = fileURLToPath(new URL("../../scripts/reconcile-phase3-audit.ts", import.meta.url));
  const tenant = "fixture-tenant", actor = "fixture-holder";
  const requestId = randomUUID(), itemId = randomUUID(), grantId = randomUUID();
  const readerClientId = randomUUID(), writerClientId = randomUUID();
  const vaultOrigin = "https://openpass-fixture.vault.azure.net";
  const backendVersion = "7".repeat(32);
  const rotatedBackendVersion = "8".repeat(32);
  const start = Date.parse("2026-12-08T18:00:00.000Z");
  let now = start;
  const clock = () => now;
  const stamp = (at: number) => new Date(at).toISOString();
  const matching = {
    at: stamp(start + 500), callerClientId: readerClientId,
    secretId: vaultOrigin + "/secrets/pilot-fixture/" + backendVersion, succeeded: true,
  };
  const delivered: typeof matching[] = [];
  const { reader } = createKeyVaultCustody({ vaultUrl: vaultOrigin, readerClientId, writerClientId }, {
    reader: { async getSecret(name, options) {
      assert.equal(name, "pilot-fixture");
      const version = delivered.length === 0 ? backendVersion : rotatedBackendVersion;
      assert.equal(options?.version, version);
      delivered.push({
        at: stamp(now), callerClientId: readerClientId,
        secretId: vaultOrigin + "/secrets/" + name + "/" + version, succeeded: true,
      });
      return { name, value: "synthetic-credential", properties: { name, vaultUrl: vaultOrigin, version, enabled: true } };
    } },
    writer: { async setSecret() { assert.fail("The fixture reader must not write"); } },
  });
  const expected = {
    tenantId: tenant, requestId, itemId, grantId, holderRef: actor, vaultOrigin, readerClientId,
    windowStart: stamp(start - 1000), windowEnd: stamp(start + 3000), secretGets: delivered,
  };
  const operation = { tenant, actor, itemId, grantId, requestId, clock };
  const grant = { issuerGrantId: "fixture-grant", holderRef: actor, compositionId: "fixture-composition" };
  const db = openStore(database, clock, STAGING_DESTINATION, STAGING_OPERATION);
  try {
    const version = stageVersion(db, operation, { label: "Fixture", name: "pilot-fixture" });
    recordBackendVersion(db, operation, version, backendVersion);
    activateVersion(db, operation, version);
    db.prepare("INSERT INTO grants(tenant,id,item_id,issuer_ref,holder,composition,expires_at,state) VALUES(?,?,?,?,?,?,?,'active')")
      .run(tenant, grantId, itemId, grant.issuerGrantId, actor, grant.compositionId, stamp(start + 60_000));
    const selected = admitUse(db, operation, grant, [start + 60_000]);
    now += 500;
    assert.equal(await reader.read(selected.name, selected.backendVersion), "synthetic-credential");
    now += 500;
    finishUse(db, operation, "succeeded", "succeeded");
    assert.throws(() => admitUse(db, operation, grant, [start + 60_000]), { status: 409 });
    const rotation = stageVersion(db, operation, { expectedVersion: version.versionId });
    recordBackendVersion(db, operation, rotation, rotatedBackendVersion);
    activateVersion(db, operation, rotation);
  } finally {
    db.close();
  }

  assert.deepEqual(delivered, [matching]);
  const original = readFileSync(database);
  type ScopeOverride = Partial<Pick<typeof expected, "requestId" | "windowStart" | "windowEnd">> & {
    operatingWindow?: { start: string; end: string };
  };
  function invoke(secretGets: typeof delivered, options: ScopeOverride = {}, snapshot = database) {
    writeFileSync(projection, JSON.stringify({ ...expected, secretGets, ...options }));
    const check = spawnSync(process.execPath, ["--disable-warning=ExperimentalWarning", cli, snapshot, projection],
      { encoding: "utf8", timeout: 7000, windowsHide: true });
    assert.ifError(check.error);
    assert.equal(check.stderr, "");
    assert.equal(check.stdout.includes(readerClientId), false);
    assert.equal(check.stdout.includes(options.requestId ?? requestId), false);
    assert.equal(check.stdout.includes(backendVersion), false);
    assert.equal(check.stdout.includes(rotatedBackendVersion), false);
    return { status: check.status, result: JSON.parse(check.stdout) };
  }

  assert.deepEqual(invoke([]), { status: 2, result: { status: "incomplete", reason: "custody-read-missing" } });
  assert.deepEqual(invoke(delivered), { status: 0, result: { status: "reconciled" } });
  const operatingWindow = { start: stamp(start - 5000), end: stamp(start + 5000) };
  assert.deepEqual(invoke(delivered, { operatingWindow }), {
    status: 0, result: { status: "reconciled", singleAdmission: true },
  });
  assert.deepEqual(reconcilePilotAudit(database, { ...expected, operatingWindow: {
    ...operatingWindow, start: stamp(start + 100),
  } }), { status: "conflict", reason: "admission-outside-operating-window" });
  assert.throws(() => reconcilePilotAudit(database, { ...expected, operatingWindow: {
    start: operatingWindow.end, end: operatingWindow.start,
  } }), { name: "TypeError" });

  const secondAdmission = join(directory, "second-admission.sqlite");
  copyFileSync(database, secondAdmission);
  const interrupted = { ...operation, requestId: randomUUID() };
  const interruptedWindow = { start: stamp(start + 3500), end: stamp(start + 7000) };
  const scope = {
    requestId: interrupted.requestId, windowStart: interruptedWindow.start, windowEnd: interruptedWindow.end,
    operatingWindow: interruptedWindow,
  };
  const second = openStore(secondAdmission, clock, STAGING_DESTINATION, STAGING_OPERATION);
  let interruptedVersion;
  try {
    now = start + 4000;
    const selected = admitUse(second, interrupted, grant, [start + 60_000]);
    assert.equal(selected.backendVersion, rotatedBackendVersion);
    interruptedVersion = selected.versionId;
    now += 500;
    assert.equal(await reader.read(selected.name, selected.backendVersion), "synthetic-credential");
  } finally { second.close(); }
  const secondSnapshot = readFileSync(secondAdmission);
  assert.deepEqual(invoke(delivered, { operatingWindow }, secondAdmission), {
    status: 1, result: { status: "conflict", reason: "unexpected-operating-window-admissions" },
  });
  assert.deepEqual(invoke(delivered, { operatingWindow: { ...operatingWindow, end: stamp(start + 3500) } },
    secondAdmission), { status: 0, result: { status: "reconciled", singleAdmission: true } });
  assert.deepEqual(invoke(delivered, scope, secondAdmission), {
    status: 2, result: { status: "incomplete", reason: "terminal-missing" },
  });
  assert.deepEqual(readFileSync(secondAdmission), secondSnapshot);

  now += 500;
  const restarted = openStore(secondAdmission, clock, STAGING_DESTINATION, STAGING_OPERATION);
  try {
    const use = restarted.prepare("SELECT version,state FROM uses WHERE tenant=? AND request_id=?")
      .get(tenant, interrupted.requestId);
    assert.equal(use?.version, interruptedVersion);
    assert.equal(use?.state, "unknown");
    assert.throws(() => admitUse(restarted, interrupted, grant, [start + 60_000]), { status: 409 });
  } finally { restarted.close(); }

  const restartedAgain = openStore(secondAdmission, clock, STAGING_DESTINATION, STAGING_OPERATION);
  try {
    const events = restartedAgain.prepare("SELECT outcome,detail FROM audit WHERE tenant=? AND request_id=? AND action='use' ORDER BY seq")
      .all(tenant, interrupted.requestId);
    assert.deepEqual(events.map(row => [row.outcome, row.detail]), [
      ["admitted", "authorized"], ["unknown", "interrupted"], ["denied", "duplicate_request"],
    ]);
  } finally { restartedAgain.close(); }
  assert.deepEqual(invoke(delivered, scope, secondAdmission), {
    status: 1, result: { status: "conflict", reason: "unexpected-terminal-outcome" },
  });
  assert.deepEqual(invoke(delivered, { operatingWindow: { ...operatingWindow, end: interruptedWindow.start } },
    secondAdmission), { status: 0, result: { status: "reconciled", singleAdmission: true } });
  for (const conflicting of [
    [matching, matching],
    [{ ...matching, secretId: matching.secretId.replace(backendVersion, rotatedBackendVersion) }],
    [{ ...matching, callerClientId: writerClientId }],
    [{ ...matching, succeeded: false }],
    [{ ...matching, at: stamp(start + 2000) }],
  ]) {
    assert.deepEqual(reconcilePilotAudit(database, { ...expected, secretGets: conflicting }),
      { status: "conflict", reason: "custody-read-mismatch" });
  }
  assert.deepEqual(reconcilePilotAudit(database, { ...expected, itemId: randomUUID() }),
    { status: "conflict", reason: "admission-scope" });
  assert.deepEqual(reconcilePilotAudit(database, { ...expected, secretGets: [{ ...matching, at: stamp(start - 2000) }] }),
    { status: "incomplete", reason: "custody-read-missing" });
  assert.deepEqual(readFileSync(database), original);
});
