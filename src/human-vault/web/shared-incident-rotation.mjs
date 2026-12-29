import { createKey, rekeyBreachMonitoring, rekeyIncidentRecord, rekeyItem, unlockKey } from "./crypto.mjs";

const pageSize = 32;
const validVersion = value => Number.isSafeInteger(value) && value >= 1;

// A new invocation always restarts an unfinished stage. Re-encryption uses
// random nonces, so replaying an old page after losing its reply would not
// reproduce the server's exact staged ciphertext. Resetting leaves the old
// active rows and removal write hold intact until finalization succeeds.
export async function rotateSharedIncidentVault(api, current, path, code, generatedCode, loadItems, active) {
  if (!active()) return;
  const expectedKeyGeneration = current.keyGeneration;
  const expectedRotationEpoch = current.rotationEpoch;
  const pin = { expectedKeyGeneration, expectedRotationEpoch };
  const status = await api(path + "/rotation");
  if (!active()) return;
  if (!status.rotationRequired || status.keyGeneration !== expectedKeyGeneration ||
      status.rotationEpoch !== expectedRotationEpoch) throw new TypeError("Shared vault rotation changed");

  let replacement;
  let wrap;
  let stageKeyDigest;
  if (status.stage) {
    wrap = status.stage.key;
    stageKeyDigest = status.stage.stageKeyDigest;
    try {
      replacement = await unlockKey(current.id, wrap, code);
    } catch {
      throw new TypeError("Use the saved replacement code from the interrupted rotation");
    }
    if (!active()) return;
    await api(path + "/rotation/reset", "POST", { ...pin, stageKeyDigest });
    if (!active()) return;
  } else {
    if (code !== generatedCode) throw new TypeError("Generate and save a new replacement code");
    const created = await createKey(current.id, code);
    replacement = created.key;
    wrap = { salt: created.salt, wrapped: created.wrapped };
  }
  if (!active()) return;
  const started = await api(path + "/rotation/start", "POST", { ...pin, ...wrap });
  if (!active()) return;
  if (typeof started?.stageKeyDigest !== "string" ||
      status.stage && started.stageKeyDigest !== stageKeyDigest) {
    throw new TypeError("Shared vault rotation stage changed");
  }
  stageKeyDigest = started.stageKeyDigest;

  let pending = [];
  async function flush() {
    if (!pending.length || !active()) return;
    const rows = pending;
    await api(path + "/rotation/page", "PUT", { ...pin, stageKeyDigest, rows });
    if (active()) pending = [];
  }
  async function stage(row) {
    pending.push(row);
    if (pending.length === pageSize) await flush();
  }

  const originalItems = await loadItems();
  if (!active()) return;
  if (!Array.isArray(originalItems) || originalItems.length > 100) {
    throw new TypeError("Invalid shared vault item list");
  }
  const items = [];
  for (const item of originalItems) {
    if (!validVersion(item.version) || !item.envelope) throw new TypeError("Invalid shared item revision");
    const envelope = await rekeyItem(current.key, replacement, current.id, item.id,
      item.version, item.envelope);
    if (!active()) return;
    items.push({ ...item, envelope });
    await stage({ kind: "item", id: item.id, version: item.version, sealed: envelope });
    if (!active()) return;
  }

  const cases = await api(path + "/incidents");
  if (!active()) return;
  if (!Array.isArray(cases) || cases.length > 128) throw new TypeError("Invalid shared incident list");
  for (const incident of cases) {
    if (!validVersion(incident.version) || !incident.sealed) throw new TypeError("Invalid shared incident revision");
    const sealed = await rekeyIncidentRecord(current.key, replacement, current.id,
      incident.id, incident.version, incident.sealed);
    if (!active()) return;
    await stage({ kind: "case", id: incident.id, version: incident.version, sealed });
    if (!active()) return;
    let after = 0;
    while (true) {
      const page = await api(path + "/incidents/" + incident.id + "/revisions/" + after);
      if (!active()) return;
      if (!page || !Array.isArray(page.revisions) || page.revisions.length > 50 ||
          typeof page.hasMore !== "boolean" || page.hasMore && !page.revisions.length) {
        throw new TypeError("Invalid shared incident revision page");
      }
      for (const row of page.revisions) {
        if (!validVersion(row.version) || row.version <= after || row.version >= incident.version ||
            !row.sealed) throw new TypeError("Invalid shared incident revision order");
        const prior = await rekeyIncidentRecord(current.key, replacement, current.id,
          incident.id, row.version, row.sealed);
        if (!active()) return;
        await stage({ kind: "revision", id: incident.id, version: row.version, sealed: prior });
        if (!active()) return;
        after = row.version;
      }
      if (!page.hasMore) break;
    }
  }
  const coverage = await api(path + "/breach-monitoring");
  if (!active()) return;
  if (coverage) {
    if (!validVersion(coverage.version) || !coverage.sealed) {
      throw new TypeError("Invalid shared breach coverage revision");
    }
    const sealed = await rekeyBreachMonitoring(current.key, replacement, current.id,
      coverage.version, coverage.sealed);
    if (!active()) return;
    await stage({ kind: "coverage", id: current.id, version: coverage.version, sealed });
  }
  await flush();
  if (!active()) return;
  const result = await api(path + "/rotation/finish", "POST", { ...pin, stageKeyDigest });
  if (!active()) return;
  if (result?.keyGeneration !== expectedKeyGeneration + 1) {
    throw new TypeError("Shared vault rotation did not confirm the next key generation");
  }
  return { key: replacement, keyGeneration: result.keyGeneration, items };
}
