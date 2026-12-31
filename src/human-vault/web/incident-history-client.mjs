import { openIncidentRecord, sealIncidentRecord } from "./crypto.mjs";
import { advanceGuidedIncidentPasswordChange, beginGuidedIncidentPasswordChange,
  changeIncidentAction, changeIncidentInbox, claimExternalAlertDelivery,
  completeGuidedIncidentPasswordChange, confirmIncidentPasswordOutcome, incidentView,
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

function extendSourceTimeline(events, next) {
  if (!Array.isArray(next) || next.length === 0) return { events, overlap: false };
  if (events.length === 0) return { events: [...next], overlap: true };
  for (let shared = Math.min(events.length, next.length); shared > 0; shared--) {
    if (JSON.stringify(events.slice(-shared)) === JSON.stringify(next.slice(0, shared))) {
      return { events: [...events, ...next.slice(shared)], overlap: true };
    }
  }
  return { events: [...events, ...next], overlap: false };
}

// Page prior ciphertext only while the selected vault is unlocked. The caller
// supplies an authorized page route and a decoder bound to the same custody
// scope; missing pre-archive versions are reported rather than hidden.
export async function readIncidentTimeline(current, active, readPage, openVersion) {
  if (!active()) return;
  if (!current?.record?.identity ||
      !Number.isSafeInteger(current.version) || current.version < 1) {
    throw new TypeError("Invalid incident timeline scope");
  }
  let after = 0;
  let expected = 1;
  let complete = true;
  let events = [];
  while (true) {
    const page = await readPage(after);
    if (!active()) return;
    if (!page || !Array.isArray(page.revisions) || page.revisions.length > 50 ||
        typeof page.hasMore !== "boolean" || page.hasMore && page.revisions.length === 0) {
      throw new TypeError("Invalid incident revision page");
    }
    for (const row of page.revisions) {
      if (!Number.isSafeInteger(row?.version) || row.version <= after ||
          row.version >= current.version) throw new TypeError("Invalid incident revision order");
      if (row.version !== expected) complete = false;
      const record = await openVersion(row);
      if (!active()) return;
      if (record.identity !== current.record.identity) throw new TypeError("Incident timeline changed scope");
      if (row.version === 1 && record.sourceTimelineIncomplete) complete = false;
      const merged = extendSourceTimeline(events, record.sourceEvents);
      events = merged.events;
      if (!merged.overlap) complete = false;
      after = row.version;
      expected = after + 1;
    }
    if (!page.hasMore) break;
  }
  if (expected !== current.version) complete = false;
  if (current.version === 1 && current.record.sourceTimelineIncomplete) complete = false;
  const merged = extendSourceTimeline(events, current.record.sourceEvents);
  events = merged.events;
  if (!merged.overlap || events.length === 0) complete = false;
  return { events, complete };
}

// Personal uses its owner-only route and the current unlocked key.
export async function readOwnerIncidentTimeline(api, key, vaultId, current, active) {
  if (!active()) return;
  if (current?.record?.vaultId !== vaultId) throw new TypeError("Invalid incident timeline scope");
  return readIncidentTimeline(current, active,
    after => api(path(vaultId) + "/" + current.id + "/revisions/" + after),
    row => openIncidentRecord(key, vaultId, current.id, row.version, row.sealed));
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

// Accept only a qualified upgrade result after the new saved login is read
// from the same unlocked vault. A lost CAS reply needs a fresh history read;
// this function never retries site submission or promotes a saved password.
export async function saveVerifiedIncidentPasswordOutcome(api, key, vaultId, current,
  binding, outcome, readScope, active) {
  if (!active() || !current || current.record.vaultId !== vaultId) return;
  if (typeof readScope !== "function") throw new TypeError("Saved login read is required");
  const entries = await readScope(active);
  if (!active()) return;
  if (!Array.isArray(entries)) throw new TypeError("Saved login scope is unavailable");
  const matching = entries.filter(candidate => candidate.id === binding?.itemId);
  if (matching.length !== 1) throw new TypeError("Saved login scope is ambiguous");
  const entry = matching[0];
  const record = confirmIncidentPasswordOutcome(current.record, binding, outcome, entry);
  const version = current.version + 1;
  const sealed = await sealIncidentRecord(key, vaultId, current.id, version, record);
  if (!active()) return;
  const result = await api(path(vaultId) + "/" + current.id, {
    method: "PUT", payload: { expectedVersion: current.version, sealed },
  });
  if (!active()) return;
  if (result?.version !== version) throw new TypeError("Incident password result version changed");
  return { ...current, version, record, view: incidentView(record, vaultId, true) };
}
// Each owner decision is a separate encrypted CAS write. An uncertain website
// outcome can be resumed after unlock, but this path never submits or retries
// a site change. Completion is owner-reported after a separate saved-item write.
export async function decideOwnerGuidedPasswordChange(api, key, vaultId, current,
  id, decision, readScope, active) {
  if (!active() || !current || current.record.vaultId !== vaultId) return;
  if (typeof readScope !== "function") throw new TypeError("Saved login read is required");
  const entries = await readScope(active);
  if (!active()) return;
  if (!Array.isArray(entries)) throw new TypeError("Saved login scope is unavailable");
  const step = current.record.actions.find(candidate => candidate.id === id &&
    candidate.applicable && candidate.kind === "change-password");
  if (!step) throw new TypeError("Incident password action is no longer current");
  const matching = entries.filter(candidate => candidate.id === step.itemId);
  if (matching.length !== 1) throw new TypeError("Saved login scope is ambiguous");
  const entry = matching[0];
  const record = decision === "start"
    ? beginGuidedIncidentPasswordChange(current.record, vaultId, id, entry,
      crypto.randomUUID(), new Date().toISOString())
    : decision === "complete"
      ? completeGuidedIncidentPasswordChange(current.record, vaultId, id, entry)
      : advanceGuidedIncidentPasswordChange(current.record, vaultId, id, decision, entry);
  const version = current.version + 1;
  const sealed = await sealIncidentRecord(key, vaultId, current.id, version, record);
  if (!active()) return;
  const result = await api(path(vaultId) + "/" + current.id, {
    method: "PUT", payload: { expectedVersion: current.version, sealed },
  });
  if (!active()) return;
  if (result?.version !== version) throw new TypeError("Guided incident version changed");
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
