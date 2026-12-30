import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { test } from "node:test";
// @ts-expect-error Exercise the same browser cryptography used by the rotation form.
import { createKey, openBreachMonitoring, openIncidentRecord, openItemSummary, sealBreachMonitoring, sealIncidentRecord, sealItem } from "../../src/human-vault/web/crypto.mjs";
// @ts-expect-error Exercise the encrypted per-vault coverage setting.
import { defaultBreachMonitoring } from "../../src/human-vault/web/breach-monitoring.mjs";
// @ts-expect-error Exercise the browser incident schema.
import { reconcileValidatedIncident } from "../../src/human-vault/web/incident-response.mjs";
// @ts-expect-error Exercise the browser rotation client.
import { rotateSharedIncidentVault } from "../../src/human-vault/web/shared-incident-rotation.mjs";

test("shared rotation stages current items, current cases and every archived revision in bounded pages", async () => {
  const vault = randomUUID();
  const item = randomUUID();
  const incident = randomUUID();
  const code = "synthetic replacement unlock code for staged rotation";
  const { key: oldKey } = await createKey(vault, "synthetic previous unlock code for staged rotation");
  const summary = { type: "login", title: "Fixture", username: "fixture", website: "https://example.test" };
  const envelope = await sealItem(oldKey, vault, item, 1,
    { summary, secret: { password: "synthetic-secret" } });
  const record = reconcileValidatedIncident(null, vault,
    { source: "synthetic-source", notice: "notice-1", revision: 1, reportedOn: "2026-12-01",
      host: "example.test", state: "active", types: ["credentials"] },
    [{ itemId: item, itemVersion: 1, origin: "https://example.test", relationship: "affected" }]).record;
  const revisions: Array<{ version: number; sealed: { iv: string; data: string } }> = [];
  for (let version = 1; version <= 55; version++) {
    revisions.push({ version, sealed: await sealIncidentRecord(oldKey, vault, incident, version, record) });
  }
  const current = { id: incident, item, version: 56,
    sealed: await sealIncidentRecord(oldKey, vault, incident, 56, record) };
  const coveragePolicy = defaultBreachMonitoring();
  const coverage = { version: 1,
    sealed: await sealBreachMonitoring(oldKey, vault, 1, coveragePolicy) };
  const state = { generation: 1, held: true, epoch: 2,
    stage: null as null | { key: object; stageKeyDigest: string },
    rows: [] as Array<{ kind: string; id: string; version: number; sealed: unknown }>,
    pages: [] as number[], reset: 0, failPage: false };
  const path = "/v1/shared-vaults/" + vault;
  const stageKeyDigest = "a".repeat(43);
  const api = async (url: string, method = "GET", payload?: Record<string, any>) => {
    if (url === path + "/rotation" && method === "GET") return {
      keyGeneration: state.generation, rotationEpoch: state.epoch,
      rotationRequired: state.held, stage: state.stage,
    };
    if (url === path + "/rotation/reset" && method === "POST") {
      assert.deepEqual(payload, { expectedKeyGeneration: 1, expectedRotationEpoch: 2, stageKeyDigest });
      state.rows = [];
      state.stage = null;
      state.reset++;
      return {};
    }
    if (url === path + "/rotation/start" && method === "POST") {
      assert.equal(payload?.expectedKeyGeneration, 1);
      state.stage = { key: { salt: payload?.salt, wrapped: payload?.wrapped }, stageKeyDigest };
      return { key: state.stage.key, stageKeyDigest };
    }
    if (url === path + "/rotation/page" && method === "PUT") {
      if (!payload?.rows) throw new Error("Missing staged rotation rows");
      assert.equal(payload.stageKeyDigest, stageKeyDigest);
      assert.ok(payload.rows.length > 0 && payload.rows.length <= 32);
      state.rows.push(...payload.rows);
      state.pages.push(payload.rows.length);
      if (state.failPage) {
        state.failPage = false;
        throw new Error("Reply lost after stage accepted");
      }
      return { accepted: payload.rows.length };
    }
    if (url === path + "/rotation/finish" && method === "POST") {
      assert.equal(payload?.stageKeyDigest, stageKeyDigest);
      assert.equal(state.rows.length, 58);
      assert.equal(new Set(state.rows.map(row => JSON.stringify([row.kind, row.id, row.version]))).size, 58);
      state.generation = 2;
      state.held = false;
      state.stage = null;
      return { keyGeneration: 2 };
    }
    if (url === path + "/incidents") return [current];
    if (url === path + "/breach-monitoring") return coverage;
    if (url.startsWith(path + "/incidents/" + incident + "/revisions/")) {
      const after = Number(url.split("/").at(-1));
      const remaining = revisions.filter(row => row.version > after);
      return { revisions: remaining.slice(0, 50), hasMore: remaining.length > 50 };
    }
    throw new Error("Unexpected rotation route: " + url);
  };
  const authority = { id: vault, key: oldKey, keyGeneration: 1, rotationEpoch: 2 };
  const items = [{ id: item, version: 1, envelope, summary }];
  state.failPage = true;
  await assert.rejects(rotateSharedIncidentVault(api, authority, path, code, code,
    async () => items, () => true), /Reply lost/);
  assert.equal(state.rows.length, 32);
  assert.equal(state.held, true);
  const result = await rotateSharedIncidentVault(api, authority, path, code, "",
    async () => items, () => true);
  assert.equal(state.reset, 1);
  assert.equal(state.held, false);
  assert.deepEqual(state.pages.slice(-2), [32, 26]);
  assert.deepEqual(await openItemSummary(result.key, vault, item, result.items[0]), summary);
  for (const kind of ["case", "revision"]) {
    const row = state.rows.find(candidate => candidate.kind === kind)!;
    assert.deepEqual(await openIncidentRecord(result.key, vault, incident, row.version, row.sealed), record);
  }
  const rotatedCoverage = state.rows.find(row => row.kind === "coverage")!;
  assert.deepEqual(await openBreachMonitoring(result.key, vault, 1, rotatedCoverage.sealed), coveragePolicy);
  await assert.rejects(openBreachMonitoring(oldKey, vault, 1, rotatedCoverage.sealed));
  await assert.rejects(openIncidentRecord(oldKey, vault, incident, 56,
    state.rows.find(row => row.kind === "case")!.sealed));
});
