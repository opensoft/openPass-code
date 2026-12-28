import { breachAlertAllowed } from "./breach-monitoring.mjs";
import { currentHibpSnapshot } from "./hibp-catalog.mjs";
import { planHibpAudit } from "./hibp-audit.mjs";

const hintKey = "openpass-security-review-v1";
const hintLifetime = 10 * 60_000;

// The URL and tab-local hint carry no incident, vault, account, or site data.
// A hint is navigation only; it never grants access to incident history.
export function captureIncidentReviewHint({ location = globalThis.location,
  history = globalThis.history, storage, now = () => Date.now() } = {}) {
  try {
    const url = new URL(location.href);
    if (url.pathname !== "/" || url.searchParams.get("security") !== "review") return false;
    const store = storage ?? globalThis.sessionStorage;
    store.setItem(hintKey, String(now() + hintLifetime));
    url.searchParams.delete("security");
    history.replaceState(null, "", url.pathname + url.search + url.hash);
    return true;
  } catch { return false; }
}

export function incidentReviewHintPending({ storage, now = () => Date.now() } = {}) {
  try {
    const store = storage ?? globalThis.sessionStorage;
    const expires = Number(store.getItem(hintKey));
    if (Number.isSafeInteger(expires) && expires > now() && expires <= now() + hintLifetime) {
      return true;
    }
    store.removeItem(hintKey);
  } catch { /* No browser storage or an expired hint grants no review. */ }
  return false;
}

export function clearIncidentReviewHint({ storage } = {}) {
  try { (storage ?? globalThis.sessionStorage).removeItem(hintKey); }
  catch { /* No protected data is stored in this hint. */ }
}

// A notification tap is not evidence. Reconcile the current public catalog
// against the latest authorized Personal summaries before showing history.
export function canOpenIncidentReview({ policy, target, permission, snapshot,
  entries, history, vaultId, now = Date.now() }) {
  if (!target || !["browser", "android"].includes(target.channel) || permission !== "granted" ||
      !breachAlertAllowed(policy, target) ||
      !snapshot || !currentHibpSnapshot(snapshot, now) ||
      !Array.isArray(entries) || !Array.isArray(history)) return false;
  try {
    if (planHibpAudit(snapshot, entries, history.map(row => row.record), vaultId, now)
      .changes.length) return false;
    return history.some(row => !row.record.sourceHold && row.record.report.state === "active" &&
      row.record.matches.some(match => match.relationship === "affected") &&
      row.record.externalDelivery?.some(delivery => delivery.state === "delivered" &&
        delivery.target === target.id));
  } catch { return false; }
}
