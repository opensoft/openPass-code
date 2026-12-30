import { openItemSummary, sealIncidentRecord } from "./crypto.mjs";
import { readSharedBreachCoverage } from "./shared-hibp-audit.mjs";
import { readSharedIncidentHistory } from "./scoped-incident-history.mjs";
import { claimExternalAlertDelivery, recordExternalAlertDelivery } from "./incident-response.mjs";
import { deliverOwnerIncidentNotice } from "./incident-delivery.mjs";

const canWrite = vault => ["owner", "manager", "editor"].includes(vault?.role) &&
  !vault.rotationRequired;

// Family and shared cases stay under their own data key. A caller must hold
// that selected vault open; this function never opens another vault or enables
// notifications on its behalf.
export async function deliverSharedIncidentNotice({ api, current, path, itemId, target,
  active, recheck, ...adapters }) {
  if (typeof api !== "function" || typeof active !== "function" ||
      typeof recheck !== "function" || !current?.id || !current?.key ||
      path !== `/v1/${current.family ? "household" : "shared"}-vaults/${encodeURIComponent(current.id)}` ||
      typeof itemId !== "string" || !itemId) {
    throw new TypeError("Invalid shared incident delivery scope");
  }

  async function currentVault() {
    if (!active() || !await recheck(current) || !active()) return null;
    const latest = await api(path);
    if (!active() || latest?.keyGeneration !== current.keyGeneration ||
        latest?.rotationEpoch !== current.rotationEpoch ||
        latest?.audience?.version !== current.audience?.version ||
        !canWrite(latest)) return null;
    return latest;
  }

  async function readScope() {
    if (!await currentVault()) return;
    const items = await api(path + "/items");
    if (!active() || !Array.isArray(items)) return;
    const item = items.find(row => row.id === itemId);
    if (!item) return [];
    const summary = await openItemSummary(current.key, current.id, item.id, item);
    if (!await currentVault()) return;
    return [{ id: item.id, version: item.version, summary }];
  }

  async function readPolicy() {
    if (!await currentVault()) return;
    return readSharedBreachCoverage(api, current, path);
  }

  async function readHistory() {
    if (!await currentVault()) return;
    const history = await readSharedIncidentHistory(api, current.key, current.id, path, active);
    if (!history || !await currentVault()) return;
    // The manual scoped audit stores a case per affected item. Two items may
    // therefore hold the same notice/site key. Until a vault-level claim can
    // coordinate those rows, fail closed rather than send two OS notices.
    const sites = new Set();
    for (const row of history) for (const match of row.record.matches) {
      if (match.relationship !== "affected") continue;
      const site = JSON.stringify([row.record.identity, new URL(match.origin).hostname]);
      if (sites.has(site)) return;
      sites.add(site);
    }
    return history.filter(row => row.item === itemId);
  }

  async function writeDelivery(row, update) {
    const latest = await currentVault();
    if (!latest || row?.item !== itemId || row.record?.vaultId !== current.id) return;
    const items = await api(path + "/items");
    if (!active() || !Array.isArray(items)) return;
    const item = items.find(candidate => candidate.id === itemId);
    if (!item || !row.record.matches.some(match => match.itemId === itemId &&
      match.itemVersion === item.version && match.relationship === "affected")) return;
    const record = update(row.record);
    if (record === row.record) return row;
    const version = row.version + 1;
    const sealed = await sealIncidentRecord(current.key, current.id, row.id, version, record);
    if (!active() || !await currentVault()) return;
    const result = await api(path + "/incidents/" + row.id, "PUT", {
      item: itemId, expectedItemVersion: item.version, keyGeneration: latest.keyGeneration,
      ...(current.family && { audienceVersion: latest.audience.version }),
      expectedVersion: row.version, sealed,
    });
    if (!active() || result?.version !== version) return;
    return { ...row, version, record };
  }

  return deliverOwnerIncidentNotice({ ...adapters, api, key: current.key, vaultId: current.id,
    target, active, readScope, readPolicy, readHistory,
    claim: (_api, _key, _vault, row, delivery) =>
      writeDelivery(row, record => claimExternalAlertDelivery(
        record, delivery.key, delivery.token, delivery.target)),
    save: (_api, _key, _vault, row, delivery) =>
      writeDelivery(row, record => recordExternalAlertDelivery(
        record, delivery.key, delivery.token, delivery.target, delivery.receipt, delivery.at)),
    authorize: async () => Boolean(await currentVault()),
  });
}
