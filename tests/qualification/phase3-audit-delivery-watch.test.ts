import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { admitUse } from "../../src/policy/admit-use.ts";
import { STAGING_DESTINATION, STAGING_OPERATION } from "../../src/staging/profile.ts";
import { openStore } from "../../src/storage/store.ts";
import { finishUse } from "../../src/storage/uses.ts";
import { activateVersion, recordBackendVersion, stageVersion } from "../../src/storage/versions.ts";

test("Phase 3 audit watch reports and recovers a delivery gap for the independently scoped request", async t => {
  const directory = mkdtempSync(join(tmpdir(), "openpass-audit-watch-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const database = join(directory, "broker.sqlite");
  const projection = join(directory, "custody.json");
  const replacement = join(directory, "custody-next.json");
  const cli = fileURLToPath(new URL("../../scripts/reconcile-phase3-audit.ts", import.meta.url));

  const tenant = "fixture-tenant", actor = "fixture-holder";
  const requestId = randomUUID(), itemId = randomUUID(), grantId = randomUUID();
  const readerClientId = randomUUID(), backendVersion = "7".repeat(32);
  const vaultOrigin = "https://openpass-fixture.vault.azure.net";
  const start = Date.parse("2026-12-08T18:00:00.000Z");
  const stamp = (at: number) => new Date(at).toISOString();
  let now = start;
  const clock = () => now;
  const operation = { tenant, actor, itemId, grantId, requestId, clock };
  const grant = { issuerGrantId: "fixture-grant", holderRef: actor, compositionId: "fixture-composition" };
  const read = {
    at: stamp(start + 500), callerClientId: readerClientId,
    secretId: vaultOrigin + "/secrets/pilot-fixture/" + backendVersion, succeeded: true,
  };
  const scope = {
    tenantId: tenant, requestId, itemId, grantId, holderRef: actor, vaultOrigin, readerClientId,
    windowStart: stamp(start - 1000), windowEnd: stamp(start + 3000),
    operatingWindow: { start: stamp(start - 5000), end: stamp(start + 5000) },
  };

  const broker = openStore(database, clock, STAGING_DESTINATION, STAGING_OPERATION);
  try {
    const version = stageVersion(broker, operation, { label: "Fixture", name: "pilot-fixture" });
    recordBackendVersion(broker, operation, version, backendVersion);
    activateVersion(broker, operation, version);
    broker.prepare("INSERT INTO grants(tenant,id,item_id,issuer_ref,holder,composition,expires_at,state) VALUES(?,?,?,?,?,?,?,'active')")
      .run(tenant, grantId, itemId, grant.issuerGrantId, actor, grant.compositionId, stamp(start + 60_000));
    assert.equal(admitUse(broker, operation, grant, [start + 60_000]).backendVersion, backendVersion);
    now += 1000;
    finishUse(broker, operation, "succeeded", "succeeded");
  } finally {
    broker.close();
  }
  const snapshot = readFileSync(database);

  function publish(reads: typeof read[], expected = scope) {
    writeFileSync(replacement, JSON.stringify({ ...expected, secretGets: reads }));
    renameSync(replacement, projection);
  }

  async function watch(total: number, afterGap?: () => void) {
    const child = spawn(process.execPath, ["--disable-warning=ExperimentalWarning", cli, database, projection,
      "--watch", "50", String(total)], {
      signal: AbortSignal.timeout(8000), stdio: ["ignore", "pipe", "pipe"], windowsHide: true,
    });
    const stdout: string[] = [];
    let stderr = "";
    child.stderr.setEncoding("utf8").on("data", chunk => { stderr += chunk; });
    const lines = createInterface({ input: child.stdout });
    lines.on("line", line => {
      stdout.push(line);
      if (stdout.length === 1) afterGap?.();
    });
    const [code] = await once(child, "close");
    assert.equal(stderr, "");
    const serialized = stdout.join("\n");
    for (const field of [requestId, readerClientId, backendVersion, vaultOrigin]) {
      assert.equal(serialized.includes(field), false, "watch output must omit protected evidence");
    }
    return { code, events: stdout.map(line => JSON.parse(line)) };
  }

  const gap = { status: "incomplete", reason: "custody-read-missing" };
  publish([]);
  // The recovery window is shorter than one polling interval.
  assert.deepEqual(await watch(290, () => publish([read])),
    { code: 0, events: [gap, { status: "reconciled", singleAdmission: true }] });

  publish([]);
  assert.deepEqual(await watch(5000, () => publish([read], { ...scope, readerClientId: randomUUID() })),
    { code: 1, events: [gap, { status: "conflict", reason: "projection-scope-changed" }] });

  publish([]);
  assert.deepEqual(await watch(5000, () => publish([read], {
    ...scope, operatingWindow: { ...scope.operatingWindow, end: stamp(start + 6000) },
  })), { code: 1, events: [gap, { status: "conflict", reason: "projection-scope-changed" }] });

  publish([]);
  assert.deepEqual(await watch(300), { code: 2, events: [gap] });
  assert.deepEqual(readFileSync(database), snapshot);
});
