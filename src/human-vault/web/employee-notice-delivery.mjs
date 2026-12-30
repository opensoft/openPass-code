import { checkIncidentRecord } from "./incident-response.mjs";

const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const receipt = /^[A-Za-z0-9_-]{8,128}$/;
const host = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const fields = ["key", "token", "target", "state", "receipt", "deliveredAt"];
const timestamp = value => typeof value === "string" &&
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value) &&
  Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === value;

function keyParts(key) {
  if (typeof key !== "string" || key.length > 600) return null;
  let parts;
  try { parts = JSON.parse(key); } catch { return null; }
  if (!Array.isArray(parts) || parts.length !== 4 ||
      parts.slice(0, 2).some(value => typeof value !== "string" ||
        !value.length || value.length > 128 || /[\u0000-\u001f\u007f]/u.test(value)) ||
      !Number.isSafeInteger(parts[2]) || parts[2] < 1 ||
      typeof parts[3] !== "string" || !host.test(parts[3]) ||
      JSON.stringify(parts) !== key) return null;
  return parts;
}

export function employeeDeliveryKey(record, site) {
  checkIncidentRecord(record, record?.vaultId);
  if (record.sourceHold || record.report.state !== "active" ||
      !record.matches.some(match => match.relationship === "affected" &&
        new URL(match.origin).hostname === site)) {
    throw new TypeError("Employee notice has no current affected site");
  }
  return JSON.stringify([record.report.source, record.report.notice, record.revision, site]);
}

// The company case is item-bound and may be read by several employees. This
// ledger is instead encrypted for exactly one company principal. It stores no
// password, account name or OS notification content.
export function checkEmployeeDeliveryLedger(ledger) {
  if (!ledger || typeof ledger !== "object" || Array.isArray(ledger) ||
      Object.keys(ledger).length !== 2 || ledger.format !== 1 ||
      !Array.isArray(ledger.entries) || ledger.entries.length > 128) {
    throw new TypeError("Invalid Employee notice delivery ledger");
  }
  const keys = new Set();
  for (const entry of ledger.entries) {
    if (!entry || typeof entry !== "object" || Array.isArray(entry) ||
        Object.keys(entry).length !== fields.length ||
        fields.some(field => !Object.hasOwn(entry, field)) ||
        !keyParts(entry.key) || keys.has(entry.key) ||
        typeof entry.token !== "string" || !uuid.test(entry.token) ||
        typeof entry.target !== "string" || !uuid.test(entry.target) ||
        !["claimed", "delivered"].includes(entry.state) ||
        (entry.state === "claimed" && (entry.receipt !== null || entry.deliveredAt !== null)) ||
        (entry.state === "delivered" && (typeof entry.receipt !== "string" ||
          !receipt.test(entry.receipt) || !timestamp(entry.deliveredAt)))) {
      throw new TypeError("Invalid Employee notice delivery entry");
    }
    keys.add(entry.key);
  }
  return ledger;
}

export const emptyEmployeeDeliveryLedger = () => ({ format: 1, entries: [] });

export function claimEmployeeDelivery(ledger, key, token, target) {
  checkEmployeeDeliveryLedger(ledger);
  if (!keyParts(key) || typeof token !== "string" || !uuid.test(token) ||
      typeof target !== "string" || !uuid.test(target)) {
    throw new TypeError("Invalid Employee notice claim");
  }
  const prior = ledger.entries.find(entry => entry.key === key);
  if (prior) {
    if (prior.state === "claimed" && prior.token === token && prior.target === target) return ledger;
    throw new TypeError("Employee notice already belongs to another claim");
  }
  return checkEmployeeDeliveryLedger({ format: 1,
    entries: [...ledger.entries, { key, token, target, state: "claimed",
      receipt: null, deliveredAt: null }] });
}

export function recordEmployeeDelivery(ledger, key, token, target, value, at) {
  checkEmployeeDeliveryLedger(ledger);
  if (typeof value !== "string" || !receipt.test(value) || !timestamp(at)) {
    throw new TypeError("Invalid Employee notice receipt");
  }
  const prior = ledger.entries.find(entry => entry.key === key);
  if (!prior || prior.token !== token || prior.target !== target) {
    throw new TypeError("Employee notice is not claimed by this installation");
  }
  if (prior.state === "delivered") {
    if (prior.receipt === value && prior.deliveredAt === at) return ledger;
    throw new TypeError("Conflicting Employee notice receipt");
  }
  return checkEmployeeDeliveryLedger({ format: 1, entries: ledger.entries.map(entry =>
    entry.key === key ? { ...entry, state: "delivered", receipt: value, deliveredAt: at } : entry) });
}
