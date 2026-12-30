import { matchesLoginOrigin } from "./checkout-client.mjs";
import { openPassword, openUpgradePending, sealUpgradePending } from "./crypto.mjs";
import { generatePasswordForSite } from "./password-generator.mjs";

function exactOrigin(value) {
  try {
    const url = new URL(value);
    if (url.protocol === "https:" && url.origin === value && !url.username && !url.password) return value;
  } catch {
    // Unsupported or malformed site rules cannot authorize a change.
  }
  throw new TypeError("Upgrade adapter needs an exact HTTPS origin");
}

function target(entry, adapter) {
  if (!entry || typeof entry.id !== "string" || !entry.id ||
      !Number.isSafeInteger(entry.version) || entry.version < 1 ||
      !entry.envelope || entry.archived || entry.summary?.type !== "login" ||
      typeof entry.summary.username !== "string" || !entry.summary.username.trim() ||
      typeof entry.summary.website !== "string" || !adapter ||
      typeof adapter.id !== "string" || !adapter.id ||
      typeof adapter.version !== "string" || !adapter.version ||
      typeof adapter.origin !== "string") {
    throw new TypeError("Login is not eligible for an automatic upgrade");
  }
  const origin = exactOrigin(adapter.origin);
  if (!matchesLoginOrigin(entry.summary.website, origin)) {
    throw new TypeError("Login and adapter origins differ");
  }
  return Object.freeze({ id: entry.id, version: entry.version,
    account: entry.summary.username, origin, adapterId: adapter.id, adapterVersion: adapter.version });
}

// Call only after the owner has reviewed and explicitly approved the selected
// accounts. This binds the decision, but does not generate or submit a password.
export function bindApprovedUpgradeBatch(vaultId, entries, selectedIds, adapters) {
  if (typeof vaultId !== "string" || !vaultId || !Array.isArray(entries) ||
      !Array.isArray(selectedIds) || !selectedIds.length || !(adapters instanceof Map)) {
    throw new TypeError("Invalid upgrade selection");
  }
  const byId = new Map();
  for (const entry of entries) {
    if (!entry || typeof entry.id !== "string" || byId.has(entry.id)) {
      throw new TypeError("Ambiguous upgrade item");
    }
    byId.set(entry.id, entry);
  }
  const selected = new Set();
  const accounts = new Set();
  const targets = [];
  for (const id of selectedIds) {
    if (typeof id !== "string" || selected.has(id)) throw new TypeError("Duplicate upgrade selection");
    selected.add(id);
    const entry = byId.get(id);
    if (!entry || typeof entry.summary?.website !== "string") throw new TypeError("Unknown upgrade item");
    let origin;
    try { origin = new URL(entry.summary.website).origin; }
    catch { throw new TypeError("Invalid login website"); }
    const bound = target(entry, adapters.get(origin));
    const account = JSON.stringify([bound.origin, bound.account]);
    if (accounts.has(account)) throw new TypeError("Account already selected for upgrade");
    accounts.add(account);
    targets.push(bound);
  }
  return Object.freeze({ vaultId, targets: Object.freeze(targets) });
}

// Recheck this immediately before the approved adapter sends anything to the
// site. A changed item, account, origin, adapter or vault needs new approval.
export function revalidateUpgradeTarget(batch, id, entry, vaultId, adapter, currentOrigin) {
  const approved = batch?.targets?.find(candidate => candidate.id === id);
  if (!approved || batch.vaultId !== vaultId || currentOrigin !== approved.origin) {
    throw new TypeError("Upgrade approval is outside its scope");
  }
  const current = target(entry, adapter);
  if (current.id !== approved.id || current.version !== approved.version ||
      current.account !== approved.account || current.origin !== approved.origin ||
      current.adapterId !== approved.adapterId || current.adapterVersion !== approved.adapterVersion) {
    throw new TypeError("Upgrade target changed since approval");
  }
  return approved;
}

// Persist the encrypted old and candidate passwords before a versioned site adapter
// receives either value. A failed or uncertain begin leaves the site untouched;
// a later lock leaves the pending record for explicit recovery.
export async function prepareApprovedUpgradeAttempt({ batch, id, entry, vaultId, adapter,
  currentOrigin, key, active, begin, proceed }) {
  if (typeof active !== "function" || typeof begin !== "function" ||
      typeof proceed !== "function" || !key ||
      !adapter?.passwordRules || typeof adapter.passwordRules !== "object" ||
      Array.isArray(adapter.passwordRules) ||
      !Number.isInteger(adapter.passwordRules.minimumLength) ||
      typeof adapter.passwordRules.allowedCharacters !== "string" ||
      !Array.isArray(adapter.passwordRules.requiredGroups)) {
    throw new TypeError("Upgrade preparation needs site rules and a live vault");
  }
  const requireActive = () => {
    if (!active()) throw new DOMException("Upgrade no longer active", "AbortError");
  };
  requireActive();
  const target = revalidateUpgradeTarget(batch, id, entry, vaultId, adapter, currentOrigin);
  const previousPassword = await openPassword(key, vaultId, id, entry);
  if (typeof previousPassword !== "string" || !previousPassword) {
    throw new TypeError("Saved login has no usable password");
  }
  requireActive();
  revalidateUpgradeTarget(batch, id, entry, vaultId, adapter, currentOrigin);
  let candidatePassword;
  for (let attempt = 0; attempt < 5; attempt++) {
    candidatePassword = generatePasswordForSite(adapter.passwordRules);
    if (candidatePassword !== previousPassword) break;
  }
  if (candidatePassword === previousPassword) {
    throw new TypeError("Could not generate a distinct password");
  }
  const sealed = await sealUpgradePending(key, vaultId, target,
    { previousPassword, candidatePassword });
  requireActive();
  const pending = await begin({ item: id, expectedVersion: target.version, sealed });
  if (typeof pending?.attempt !== "string" || !pending.attempt ||
      !Number.isSafeInteger(pending.stateVersion) || pending.stateVersion < 1) {
    throw new TypeError("Upgrade pending write was not confirmed");
  }
  requireActive();
  await proceed({ target, attempt: pending.attempt, stateVersion: pending.stateVersion,
    previousPassword, candidatePassword });
  return Object.freeze({ item: id, attempt: pending.attempt,
    stateVersion: pending.stateVersion });
}

// A site adapter must recheck this boundary before *each* site operation.
// This is a scope check, not authority to send a password: the caller must
// still have a persisted pending attempt and verify the site's outcome.
export function checkUpgradeSiteScope(batch, id, entry, vaultId, adapter, step) {
  if (!step || !["account-check", "submit-change", "verify-outcome", "mfa-response"].includes(step.kind) ||
      typeof step.documentUrl !== "string" || typeof step.account !== "string") {
    throw new TypeError("Invalid upgrade site step");
  }
  let document;
  try { document = new URL(step.documentUrl); }
  catch { throw new TypeError("Invalid upgrade site document"); }
  const approved = revalidateUpgradeTarget(batch, id, entry, vaultId, adapter, document.origin);
  if (!matchesLoginOrigin(step.documentUrl, approved.origin) || step.account !== approved.account) {
    throw new TypeError("Upgrade site document or account changed");
  }
  if (step.kind === "mfa-response") {
    const challenge = step.activeChallenge;
    if (!challenge || typeof step.challengeId !== "string" || !step.challengeId ||
        challenge.id !== step.challengeId || challenge.origin !== approved.origin ||
        challenge.account !== approved.account || challenge.vaultId !== vaultId ||
        challenge.itemId !== approved.id ||
        challenge.itemVersion !== approved.version || challenge.adapterId !== approved.adapterId ||
        challenge.adapterVersion !== approved.adapterVersion ||
        challenge.documentUrl !== step.documentUrl || challenge.consumed !== false ||
        !Number.isSafeInteger(challenge.expiresAt) || challenge.expiresAt <= Date.now()) {
      throw new TypeError("MFA challenge is not active for this upgrade");
    }
  }
  return approved;
}

// A breach catalog reports a site advisory, not that this account was exposed.
// Keep unsupported and ambiguous accounts in the guided group. No password or
// candidate is read while building the owner-facing selection.
export function reviewUpgradeLogins(entries, findings, adapters) {
  if (!Array.isArray(entries) || !Array.isArray(findings) || !(adapters instanceof Map)) {
    throw new TypeError("Invalid upgrade review inputs");
  }
  const flags = new Map(findings.map(finding => [finding.id, finding.flags]));
  const active = entries.filter(entry => !entry?.archived && entry?.envelope && entry?.summary?.type === "login");
  const accounts = new Map();
  for (const entry of active) {
    const account = entry.summary.username;
    let origin;
    try {
      origin = new URL(entry.summary.website).origin;
      if (!matchesLoginOrigin(entry.summary.website, origin) ||
          typeof account !== "string" || !account.trim()) continue;
    } catch { continue; }
    const identity = JSON.stringify([origin, account]);
    accounts.set(identity, (accounts.get(identity) ?? 0) + 1);
  }
  const rows = active.map(entry => {
    const summary = entry.summary;
    const siteFlags = flags.get(entry.id) ?? [];
    const priority = siteFlags.includes("exposed") ? 0 :
      siteFlags.some(flag => flag === "weak" || flag === "reused") ? 1 :
        siteFlags.includes("breach") ? 2 : 3;
    let origin = "";
    let handoffOrigin = "";
    let reason = "No qualified automatic site flow.";
    try {
      origin = new URL(summary.website).origin;
      if (!matchesLoginOrigin(summary.website, origin) ||
          typeof summary.username !== "string" || !summary.username.trim()) {
        throw new TypeError("Invalid saved login site or account");
      }
      handoffOrigin = origin;
      if (accounts.get(JSON.stringify([origin, summary.username])) > 1) {
        reason = "Multiple saved logins for this account need review.";
      } else if (adapters.has(origin)) {
        target(entry, adapters.get(origin));
        reason = "";
      }
    } catch {
      reason = "The saved site needs an exact HTTPS address.";
    }
    return Object.freeze({ id: entry.id, title: summary.title, account: summary.username,
      origin, handoffOrigin, priority, flags: Object.freeze([...siteFlags]), eligible: !reason, reason });
  });
  rows.sort((a, b) => a.priority - b.priority || a.title.localeCompare(b.title) || a.id.localeCompare(b.id));
  return Object.freeze(rows);
}

// The unlocked client may show a pending change without exposing either
// password or treating a stored stage label as proof that the site accepted it.
export async function reviewPendingUpgrade(key, vaultId, record, entries) {
  if (record === null) return null;
  if (!record || typeof record.item !== "string" || !record.item ||
      !Number.isSafeInteger(record.expectedVersion) || record.expectedVersion < 1 ||
      !Number.isSafeInteger(record.stateVersion) || record.stateVersion < 1 ||
      typeof record.requiresVerification !== "boolean" || !Array.isArray(entries)) {
    throw new TypeError("Invalid pending upgrade record");
  }
  const pending = await openUpgradePending(key, vaultId, record.item, record.sealed);
  if (pending.target.version !== record.expectedVersion) throw new TypeError("Pending upgrade revision differs");
  const entry = entries.find(value => value.id === record.item);
  const itemChanged = !entry?.envelope || Boolean(entry.archived) ||
    entry.version !== pending.target.version || entry.summary?.type !== "login" ||
    entry.summary.username !== pending.target.account ||
    !matchesLoginOrigin(entry.summary.website, pending.target.origin);
  return Object.freeze({
    itemId: record.item,
    title: entry?.summary?.title ?? "Saved login",
    itemChanged,
    needsSiteCheck: record.requiresVerification || pending.stage !== "prepared",
    stage: pending.stage,
  });
}
