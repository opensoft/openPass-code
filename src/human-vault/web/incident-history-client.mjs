import { openIncidentRecord, sealIncidentRecord } from "./crypto.mjs";
import { changeIncidentAction, changeIncidentInbox, claimExternalAlertDelivery, incidentView,
  recordExternalAlertDelivery } from
  "./incident-response.mjs";

const path = vaultId => "/v1/vault/" + vaultId + "/incidents";

// The service stores ciphertext only. Decrypt after checking that the selected
// vault and unlock epoch are still current, and never return partial history.
export async function readOwnerIncidentHistory(api, key, vaultId, active) {
  if (!active()) return;
  const rows = await api(path(vaultId));
  if (!active()) return;
  if (!Array.isArray(rows) || rows.length > 128) throw new TypeError("Invalid incident history list");
  const history = [];
  for (const row of rows) {
    if (!active()) return;
    const record = await openIncidentRecord(key, vaultId, row.id, row.version, row.sealed);
    if (!active()) return;
    const view = incidentView(record, vaultId, true);
    if (!view || view.locked) throw new TypeError("Invalid incident history scope");
    history.push({ id: row.id, version: row.version, record, view });
  }
  return history.sort((a, b) => b.record.report.reportedOn.localeCompare(a.record.report.reportedOn));
}

export async function decideOwnerIncidentInbox(api, key, vaultId, current, decision, active) {
  if (!active() || !current || current.record.vaultId !== vaultId) return;
  const record = changeIncidentInbox(current.record, decision);
  const version = current.version + 1;
  const sealed = await sealIncidentRecord(key, vaultId, current.id, version, record);
  if (!active()) return;
  const result = await api(path(vaultId) + "/" + current.id, {
    method: "PUT", payload: { expectedVersion: current.version, sealed },
  });
  if (!active()) return;
  if (result.version !== version) throw new TypeError("Incident history version changed");
  return { ...current, version, record, view: incidentView(record, vaultId, true) };
}

// Owner-reported external work and inapplicable decisions are versioned under
// the vault key. A site change cannot be credited through this manual path.
export async function decideOwnerIncidentAction(api, key, vaultId, current, id, update,
  readScope, active) {
  if (!active() || !current || current.record.vaultId !== vaultId) return;
  if (!["owner-reported", "inapplicable"].includes(update?.state)) {
    throw new TypeError("Use the verified site workflow for a password change");
  }
  const step = current.record.actions.find(candidate => candidate.id === id && candidate.applicable);
  if (!step) throw new TypeError("Incident action is no longer current");
  if (step.itemId) {
    const entries = await readScope(active);
    if (!active()) return;
    if (!Array.isArray(entries) || !entries.some(entry => entry.id === step.itemId &&
      entry.version === step.itemVersion && !entry.archived && entry.summary?.type === "login")) {
      throw new TypeError("Saved login changed; refresh the incident before acting");
    }
  }
  const record = changeIncidentAction(current.record, id, update);
  if (record === current.record) return current;
  const version = current.version + 1;
  const sealed = await sealIncidentRecord(key, vaultId, current.id, version, record);
  if (!active()) return;
  const result = await api(path(vaultId) + "/" + current.id, {
    method: "PUT", payload: { expectedVersion: current.version, sealed },
  });
  if (!active()) return;
  if (result?.version !== version) throw new TypeError("Incident action version changed");
  return { ...current, version, record, view: incidentView(record, vaultId, true) };
}

// A versioned encrypted claim must be acknowledged before a platform send.
// Losing the claim reply requires rereading history; it never authorizes send.
export async function claimOwnerExternalDelivery(api, key, vaultId, current, delivery, active) {
  if (!active() || !current || current.record.vaultId !== vaultId) return;
  const record = claimExternalAlertDelivery(current.record, delivery.key, delivery.token,
    delivery.target);
  if (record === current.record) return current;
  const version = current.version + 1;
  const sealed = await sealIncidentRecord(key, vaultId, current.id, version, record);
  if (!active()) return;
  const result = await api(path(vaultId) + "/" + current.id, {
    method: "PUT", payload: { expectedVersion: current.version, sealed },
  });
  if (!active()) return;
  if (result?.version !== version) throw new TypeError("Incident claim version changed");
  return { ...current, version, record, view: incidentView(record, vaultId, true) };
}

// The delivery adapter must first obtain an opaque idempotent provider receipt.
// This stores that receipt under the vault key with CAS; a lost reply can be
// retried with the same token instead of treating a planned key as delivered.
export async function saveOwnerExternalDelivery(api, key, vaultId, current, delivery, active) {
  if (!active() || !current || current.record.vaultId !== vaultId) return;
  const record = recordExternalAlertDelivery(current.record, delivery.key, delivery.token,
    delivery.target, delivery.receipt, delivery.at);
  if (record === current.record) return current;
  const version = current.version + 1;
  const sealed = await sealIncidentRecord(key, vaultId, current.id, version, record);
  if (!active()) return;
  const result = await api(path(vaultId) + "/" + current.id, {
    method: "PUT", payload: { expectedVersion: current.version, sealed },
  });
  if (!active()) return;
  if (result.version !== version) throw new TypeError("Incident delivery version changed");
  return { ...current, version, record, view: incidentView(record, vaultId, true) };
}
