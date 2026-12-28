import { openBreachMonitoring, sealBreachMonitoring } from "./crypto.mjs";
import { checkBreachMonitoring, defaultBreachMonitoring } from "./breach-monitoring.mjs";

const path = vaultId => "/v1/vault/" + vaultId + "/breach-monitoring";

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

export async function saveOwnerBreachMonitoring(api, key, vaultId, current, policy, active) {
  if (!active()) return;
  if (!current || !Number.isSafeInteger(current.version) || current.version < 0) {
    throw new TypeError("Invalid breach monitoring version");
  }
  checkBreachMonitoring(policy);
  const version = current.version + 1;
  const sealed = await sealBreachMonitoring(key, vaultId, version, policy);
  if (!active()) return;
  const result = await api(path(vaultId), {
    method: "PUT", payload: { expectedVersion: current.version, sealed },
  });
  if (!active()) return;
  if (result?.version !== version) throw new TypeError("Breach monitoring version changed");
  return { version, policy };
}
