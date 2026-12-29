import { openBreachMonitoring, sealBreachMonitoring } from "./crypto.mjs";
import { checkBreachMonitoring, defaultBreachMonitoring } from "./breach-monitoring.mjs";

const path = vaultId => "/v1/vault/" + vaultId + "/breach-monitoring";

function auditInventory(entries) {
  if (!Array.isArray(entries) || entries.length > 100) throw new TypeError("Invalid Personal audit inventory");
  const rows = entries.map(row => {
    if (!row || typeof row.id !== "string" || !row.id ||
        !Number.isSafeInteger(row.version) || row.version < 1) {
      throw new TypeError("Invalid Personal audit revision");
    }
    return { id: row.id, version: row.version, archived: Boolean(row.archived) };
  }).sort((a, b) => a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
  if (rows.some((row, index) => index > 0 && rows[index - 1].id === row.id)) {
    throw new TypeError("Duplicate Personal audit item");
  }
  return rows;
}

// Settings are encrypted under the selected Personal key. The service sees a
// version and ciphertext, never the opt-in, alert choice or audit coverage.
export async function readOwnerBreachMonitoring(api, key, vaultId, active) {
  if (!active()) return;
  const row = await api(path(vaultId));
  if (!active()) return;
  if (row === null) return { version: 0, policy: defaultBreachMonitoring() };
  if (!row || !Number.isSafeInteger(row.version) || row.version < 1 || !row.sealed) {
    throw new TypeError("Invalid breach monitoring record");
  }
  const policy = await openBreachMonitoring(key, vaultId, row.version, row.sealed);
  if (!active()) return;
  return { version: row.version, policy };
}

export async function readOwnerBreachMonitoringHead(api, vaultId, active) {
  if (!active()) return;
  const head = await api(path(vaultId) + "/head");
  if (!active()) return;
  if (!head || typeof head.present !== "boolean" || typeof head.current !== "boolean" ||
      head.writable !== true || !Number.isSafeInteger(head.version) || head.version < 0 ||
      typeof head.digest !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(head.digest)) {
    throw new TypeError("Invalid Personal breach coverage head");
  }
  return head;
}

export async function saveOwnerBreachMonitoring(api, key, vaultId, current, policy, active,
  auditedEntries) {
  if (!active()) return;
  if (!current || !Number.isSafeInteger(current.version) || current.version < 0) {
    throw new TypeError("Invalid breach monitoring version");
  }
  checkBreachMonitoring(policy);
  const version = current.version + 1;
  const sealed = await sealBreachMonitoring(key, vaultId, version, policy);
  if (!active()) return;
  const result = await api(path(vaultId), {
    method: "PUT", payload: { expectedVersion: current.version, sealed,
      ...(auditedEntries === undefined ? {} : { inventory: auditInventory(auditedEntries) }) },
  });
  if (!active()) return;
  if (result?.version !== version) throw new TypeError("Breach monitoring version changed");
  return { version, policy };
}
