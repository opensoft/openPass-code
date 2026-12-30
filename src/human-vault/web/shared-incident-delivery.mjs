import { openItemSummary, sealIncidentRecord } from "./crypto.mjs";
import { breachAlertAllowed } from "./breach-monitoring.mjs";
import { readSharedBreachCoverage } from "./shared-hibp-audit.mjs";
import { readSharedIncidentHistory } from "./scoped-incident-history.mjs";
import { currentHibpSnapshot, readHibpSnapshot } from "./hibp-catalog.mjs";
import { coveredHibpAuditDomains, eligibleHibpAuditDomain, planHibpAudit } from "./hibp-audit.mjs";
import { claimExternalAlertDelivery, recordExternalAlertDelivery } from "./incident-response.mjs";
import { deliverOwnerIncidentNotice } from "./incident-delivery.mjs";

// A custodian can see archived cases too. An editor cannot safely deduplicate
// against a delivered case whose affected item was later removed.
const canWrite = vault => ["owner", "manager"].includes(vault?.role) &&
  !vault.rotationRequired;

// A generic URL never selects a vault or case. The caller supplies only its
// currently unlocked vault, then rechecks both the selected scope and a
// receipt delivered to this installation before showing protected history.
export async function canOpenSharedIncidentReview({ api, current, path, target,
  permissionStatus, active, recheck, readSnapshot = readHibpSnapshot,
  now = () => Date.now() }) {
  if (typeof api !== "function" || typeof active !== "function" ||
      typeof recheck !== "function" || !active() || !current?.id || !current?.key ||
      path !== `/v1/${current.family ? "household" : "shared"}-vaults/${encodeURIComponent(current.id)}` ||
      !target?.id || !["browser", "android"].includes(target.channel) ||
      typeof permissionStatus !== "function" ||
      await permissionStatus() !== "granted" || !await recheck(current) || !active()) return false;
  const { version, policy } = await readSharedBreachCoverage(api, current, path);
  const head = await api(path + "/breach-monitoring/head");
  const snapshot = await readSnapshot();
  if (!active() || !head?.current || head.version !== version ||
      policy.auditInProgress || !breachAlertAllowed(policy, target) ||
      !snapshot || !currentHibpSnapshot(snapshot, now())) return false;
  const rows = await api(path + "/items");
  if (!active() || !Array.isArray(rows) || rows.length > 128) return false;
  const items = [];
  for (const row of rows) {
    if (!row?.id || !Number.isSafeInteger(row.version)) return false;
    const summary = await openItemSummary(current.key, current.id, row.id, row);
    if (!active()) return false;
    items.push({ id: row.id, version: row.version, summary });
  }
  if (!policy.lastAudit?.complete || policy.lastAudit.catalogAt !== snapshot.fetchedAt ||
      policy.lastAudit.covered !== items.filter(item => eligibleHibpAuditDomain(item.summary)).length ||
      JSON.stringify(policy.lastAudit.coveredDomains) !==
        JSON.stringify(coveredHibpAuditDomains(items))) return false;
  const history = await readSharedIncidentHistory(api, current.key, current.id, path, active);
  if (!active() || !history) return false;
  for (const item of items) {
    const prior = history.filter(row => row.item === item.id).map(row => row.record);
    const plan = planHibpAudit(snapshot, [item], prior, current.id, now());
    if (plan.changes.length || plan.held.length) return false;
  }
  const delivered = history.some(row => items.some(item => item.id === row.item &&
    row.record.report.state === "active" && !row.record.sourceHold &&
    row.record.matches.some(match => match.itemId === item.id &&
      match.itemVersion === item.version && match.relationship === "affected") &&
    row.record.externalDelivery?.some(entry => entry.state === "delivered" &&
      entry.target === target.id)));
  if (!delivered || !await recheck(current) || !active()) return false;
  const finalHead = await api(path + "/breach-monitoring/head");
  const finalRows = await api(path + "/items");
  const finalSnapshot = await readSnapshot();
  return Boolean(active() && finalHead?.current && finalHead.version === version &&
    finalHead.digest === head.digest && Array.isArray(finalRows) &&
    finalSnapshot?.fetchedAt === snapshot.fetchedAt &&
    finalSnapshot.source === snapshot.source && currentHibpSnapshot(finalSnapshot, now()) &&
    JSON.stringify(finalRows.map(row => [row.id, row.version])) ===
      JSON.stringify(rows.map(row => [row.id, row.version])) &&
    await permissionStatus() === "granted" && await recheck(current) && active());
}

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
    const coverage = await readSharedBreachCoverage(api, current, path);
    const head = await api(path + "/breach-monitoring/head");
    if (!await currentVault() || !head?.current || head.version !== coverage.version ||
        coverage.policy.auditInProgress) return;
    return coverage;
  }

  async function readHistory() {
    if (!await currentVault()) return;
    const history = await readSharedIncidentHistory(api, current.key, current.id, path, active);
    if (!history || !await currentVault()) return;
    return history.filter(row => row.item === itemId);
  }

  // Coverage is written only after the whole current inventory is audited.
  // Every sender then chooses the same case for a notice/site key and the
  // service's versioned case write arbitrates simultaneous claims. A prior
  // claim or receipt in an archived case still blocks a second item.
  async function select(row, delivery) {
    if (!await currentVault()) return false;
    const head = await api(path + "/breach-monitoring/head");
    if (!head?.current || !active()) return false;
    const history = await readSharedIncidentHistory(api, current.key, current.id, path, active);
    if (!history || !await currentVault()) return false;
    const items = await api(path + "/items");
    if (!Array.isArray(items) || !active()) return false;
    const contenders = history.flatMap(candidate =>
      (candidate.record.externalDelivery ?? [])
        .filter(entry => entry.key === delivery.key)
        .map(entry => ({ candidate, entry })));
    const committed = contenders.filter(({ entry }) =>
      entry.state === "claimed" || entry.state === "delivered");
    if (committed.length) {
      if (committed.length !== 1 || committed[0].candidate.id !== row.id ||
          committed[0].entry.state !== "claimed" ||
          committed[0].entry.target !== target.id ||
          committed[0].entry.token !== delivery.token) return false;
    } else {
      const eligible = contenders.filter(({ candidate, entry }) =>
        entry.state === "pending" && items.some(item =>
          item.id === candidate.item && candidate.record.matches.some(match =>
            match.itemId === item.id && match.itemVersion === item.version &&
            match.relationship === "affected")));
      const chosen = eligible.sort((a, b) => a.candidate.id.localeCompare(b.candidate.id))[0];
      if (chosen?.candidate.id !== row.id) return false;
    }
    const latestHead = await api(path + "/breach-monitoring/head");
    return Boolean(active() && latestHead?.current && await currentVault());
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
    let result;
    try {
      result = await api(path + "/incidents/" + row.id, "PUT", {
        item: itemId, expectedItemVersion: item.version, keyGeneration: latest.keyGeneration,
        ...(current.family && { audienceVersion: latest.audience.version }),
        expectedVersion: row.version, sealed,
      });
    } catch (error) {
      // Another installation won the versioned claim. It may retry only after
      // reading the committed claim; this attempt must never call its OS adapter.
      if (error?.code === 409 || error?.status === 409 || error?.statusCode === 409) return;
      throw error;
    }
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
    select,
    authorize: async (_active, row, delivery) => {
      const policy = await readPolicy();
      return Boolean(policy && breachAlertAllowed(policy.policy, target) &&
        await select(row, delivery));
    },
  });
}
