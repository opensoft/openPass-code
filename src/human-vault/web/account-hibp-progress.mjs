import { inventoryHibpAuditScopes } from "./hibp-audit.mjs";
import { currentHibpSnapshot } from "./hibp-catalog.mjs";

// Same-tab navigation state for an explicit account-wide audit. It contains
// scope identifiers and opaque inventory heads, never domains, findings,
// decrypted receipts or item details. Losing this state leaves scopes pending.
const storageKey = "openpass-account-hibp-progress-v1";
const scopeKey = ({ kind, id }) => `${kind}:${id}`;
const validTime = value => typeof value === "string" && Number.isFinite(Date.parse(value)) &&
  new Date(Date.parse(value)).toISOString() === value;
const validScope = scope => scope && ["personal", "family", "shared", "employee"].includes(scope.kind) &&
  typeof scope.id === "string" && scope.id.length > 0 && scope.id.length <= 256;
const validHead = head => head?.present === true && head.current === true &&
  head.writable === true && Number.isSafeInteger(head.version) && head.version > 0 &&
  typeof head.digest === "string" && /^[A-Za-z0-9_-]{43}$/.test(head.digest);
const validPolicyVersion = version => Number.isSafeInteger(version) && version > 0 &&
  version < 1_000_000;

export function currentScheduledPersonalHead(head, version) {
  return validPolicyVersion(version) && validHead(head) && head.version === version;
}

export async function accountAuditSessionBinding(session) {
  const { tenant, subject } = session?.account ?? {};
  if (typeof tenant !== "string" || !tenant || typeof subject !== "string" || !subject ||
      typeof session.csrf !== "string" || !session.csrf) {
    throw new TypeError("Account audit requires a current sign-in");
  }
  const data = new TextEncoder().encode(JSON.stringify([tenant, subject, session.csrf]));
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", data));
  return [...digest].map(byte => byte.toString(16).padStart(2, "0")).join("");
}

function validRun(run, binding) {
  if (!run || run.version !== 1 || run.binding !== binding || !validTime(run.startedAt) ||
      (run.scheduledPolicyVersion !== undefined && !validPolicyVersion(run.scheduledPolicyVersion)) ||
      (run.catalogAt !== null && !validTime(run.catalogAt)) ||
      !Array.isArray(run.scopes) || !run.scopes.length || run.scopes.length > 128 ||
      run.scopes.some(scope => !validScope(scope)) ||
      run.scopes.filter(scope => scope.kind === "personal").length !== 1 ||
      new Set(run.scopes.map(scopeKey)).size !== run.scopes.length ||
      !Array.isArray(run.checked) || run.checked.length > run.scopes.length ||
      (run.checked.length > 0 && run.catalogAt === null)) return false;
  const allowed = new Set(run.scopes.map(scopeKey));
  return run.checked.every(entry => validScope(entry) && allowed.has(scopeKey(entry)) &&
    Number.isSafeInteger(entry.version) && entry.version > 0 &&
    typeof entry.digest === "string" && /^[A-Za-z0-9_-]{43}$/.test(entry.digest)) &&
    new Set(run.checked.map(scopeKey)).size === run.checked.length;
}

export function clearAccountHibpProgress(storage = sessionStorage) {
  try { storage.removeItem(storageKey); }
  catch { /* Navigation progress must never block sign-out or a scoped audit. */ }
}

export function readAccountHibpProgress(binding, storage = sessionStorage) {
  if (typeof binding !== "string" || !/^[0-9a-f]{64}$/.test(binding)) return null;
  let run;
  try { run = JSON.parse(storage.getItem(storageKey)); }
  catch { clearAccountHibpProgress(storage); return null; }
  if (!validRun(run, binding)) {
    if (run !== null) clearAccountHibpProgress(storage);
    return null;
  }
  return run;
}

export function startAccountHibpProgress(binding, scopes, now = new Date().toISOString(),
  storage = sessionStorage, scheduledPolicyVersion) {
  if (typeof binding !== "string" || !/^[0-9a-f]{64}$/.test(binding) || !validTime(now) ||
      (scheduledPolicyVersion !== undefined && !validPolicyVersion(scheduledPolicyVersion)) ||
      !Array.isArray(scopes) || !scopes.some(scope => scope.kind === "personal") ||
      scopes.filter(scope => scope.kind === "personal").length !== 1 ||
      scopes.length > 128 || scopes.some(scope => !validScope(scope)) ||
      new Set(scopes.map(scopeKey)).size !== scopes.length) {
    throw new TypeError("Invalid account audit inventory");
  }
  const run = { version: 1, binding, startedAt: now, catalogAt: null,
    scopes: scopes.map(({ kind, id }) => ({ kind, id })), checked: [],
    ...(scheduledPolicyVersion === undefined ? {} : { scheduledPolicyVersion }) };
  storage.setItem(storageKey, JSON.stringify(run));
  return run;
}

// Rebuild navigation after the old tab or sign-in is gone. The durable anchor
// is only Personal's encrypted complete receipt; other scopes must still be
// opened under their own keys and checked against their current heads.
export function recoverScheduledAccountHibpProgress(binding, scopes, policy, version,
  personalHead, catalog, now = Date.now(), storage = sessionStorage) {
  const audit = policy?.lastAudit;
  if (policy?.enabled !== true || !["daily", "weekly"].includes(policy.auditSchedule) ||
      audit?.complete !== true || !validTime(audit.at) || !validTime(audit.catalogAt) ||
      !currentScheduledPersonalHead(personalHead, version) ||
      !catalog || catalog.fetchedAt !== audit.catalogAt ||
      !currentHibpSnapshot(catalog, now)) return null;
  const existing = readAccountHibpProgress(binding, storage);
  if (existing && Date.parse(existing.startedAt) > Date.parse(audit.at)) return existing;
  const personal = scopes?.find(scope => scope.kind === "personal");
  if (!personal || scopes.filter(scope => scope.kind === "personal").length !== 1) return null;
  const retained = existing && existing.scheduledPolicyVersion === version &&
    existing.catalogAt === audit.catalogAt && sameScopes(existing.scopes, scopes) &&
    existing.checked.some(scope => scope.kind === "personal" && scope.id === personal.id &&
      scope.version === personalHead.version && scope.digest === personalHead.digest);
  if (retained) return existing;
  startAccountHibpProgress(binding, scopes, audit.at, storage, version);
  const recorded = recordAccountHibpScope(binding, personal, audit, personalHead, storage);
  return recorded.recorded ? recorded.run : null;
}

// Personal may save a newer encrypted policy after the scheduled check. Scoped
// writes must bind to that saved version, not the version read before its audit.
export function advanceAccountHibpScheduledPolicy(binding, startedAt, before, after,
  storage = sessionStorage) {
  const run = readAccountHibpProgress(binding, storage);
  if (!run || run.startedAt !== startedAt || run.scheduledPolicyVersion !== before ||
      !validPolicyVersion(after) || after < before) return null;
  run.scheduledPolicyVersion = after;
  try { storage.setItem(storageKey, JSON.stringify(run)); }
  catch { clearAccountHibpProgress(storage); return null; }
  return run;
}

export function pendingScheduledHibpScope(binding, scope, storage = sessionStorage) {
  const run = readAccountHibpProgress(binding, storage);
  const personal = run?.scopes.find(entry => entry.kind === "personal");
  if (!run || !validPolicyVersion(run.scheduledPolicyVersion) || !validScope(scope) ||
      !run.checked.some(entry => scopeKey(entry) === scopeKey(personal)) ||
      !run.scopes.some(entry => scopeKey(entry) === scopeKey(scope)) ||
      run.checked.some(entry => scopeKey(entry) === scopeKey(scope))) return null;
  return { version: run.scheduledPolicyVersion,
    personalId: run.scopes.find(entry => entry.kind === "personal").id };
}

// The caller has decrypted this scope's receipt while authorized and unlocked.
// Validate its completion and time here, then retain only a completed flag
// represented by the opaque head. A later head recheck is still mandatory.
export function recordAccountHibpScope(binding, scope, audit, head,
  storage = sessionStorage) {
  const run = readAccountHibpProgress(binding, storage);
  if (!run || !validScope(scope) || !run.scopes.some(entry => scopeKey(entry) === scopeKey(scope))) {
    return { run, recorded: false, reason: "not-requested" };
  }
  run.checked = run.checked.filter(entry => scopeKey(entry) !== scopeKey(scope));
  if (!audit || audit.complete !== true || !validTime(audit.at) ||
      !validTime(audit.catalogAt) || Date.parse(audit.at) < Date.parse(run.startedAt) ||
      Date.parse(audit.at) < Date.parse(audit.catalogAt) || !validHead(head)) {
    try { storage.setItem(storageKey, JSON.stringify(run)); }
    catch { clearAccountHibpProgress(storage); return { run: null, recorded: false, reason: "unavailable" }; }
    return { run, recorded: false, reason: "incomplete" };
  }
  if (run.catalogAt !== null && run.catalogAt !== audit.catalogAt) {
    // A changed catalog invalidates earlier scopes; they need a new check.
    run.checked = [];
  }
  const catalogChanged = run.catalogAt !== null && run.catalogAt !== audit.catalogAt;
  run.catalogAt = audit.catalogAt;
  run.checked.push({ kind: scope.kind, id: scope.id, version: head.version, digest: head.digest });
  try { storage.setItem(storageKey, JSON.stringify(run)); }
  catch { clearAccountHibpProgress(storage); return { run: null, recorded: false, reason: "unavailable" }; }
  return { run, recorded: true, catalogChanged };
}

// Reopening a scope may credit its existing encrypted receipt. An older
// catalog is historical evidence, not a new catalog transition for this run.
export function creditHistoricalScheduledHibpScope(binding, scope, audit, head, personalHead,
  storage = sessionStorage) {
  const run = readAccountHibpProgress(binding, storage);
  return recordAccountHibpScope(binding, scope,
    currentScheduledPersonalHead(personalHead, run?.scheduledPolicyVersion) &&
      audit?.catalogAt === run.catalogAt ? audit : null,
    head, storage);
}

export function accountHibpProgressMessage(run) {
  if (!run) return "";
  const remaining = run.scopes.length - run.checked.length;
  const personalPending = run.checked.length > 0 &&
    !run.checked.some(scope => scope.kind === "personal");
  if (!remaining) return " All scopes were checked. Final directory and inventory reconciliation " +
    "is still required before account-wide completion.";
  const next = personalPending
    ? "Personal coverage is pending. Return to Personal and run a full audit before continuing with other vaults."
    : "Open Vaults to choose each pending scope and run its audit.";
  return ` Account-wide audit in progress: ${run.checked.length} of ${run.scopes.length} scopes checked; ${remaining} pending. ` + next;
}

function sameScopes(left, right) {
  const a = left.map(scopeKey).sort();
  const b = right.map(scopeKey).sort();
  return a.length === b.length && a.every((key, index) => key === b[index]);
}

// A completed navigation record proves only that the owning pages decrypted
// their own receipts. Recheck current authorization and all opaque heads now.
export function reconcileAccountHibpProgress(run, directory, heads) {
  if (!validRun(run, run?.binding) || !(heads instanceof Map)) {
    throw new TypeError("Invalid account audit final check");
  }
  const personalId = run.scopes.find(scope => scope.kind === "personal").id;
  const current = inventoryHibpAuditScopes(directory, personalId);
  const inventoryChanged = !sameScopes(run.scopes, current);
  const checked = new Map(run.checked.map(entry => [scopeKey(entry), entry]));
  const pending = current.flatMap(scope => {
    const key = scopeKey(scope);
    const recorded = checked.get(key);
    if (!recorded) return [{ ...scope, reason: "not-checked" }];
    const finalHead = heads.get(key);
    return validHead(finalHead) && recorded.version === finalHead.version &&
      recorded.digest === finalHead.digest ? [] : [{ ...scope, reason: "changed" }];
  });
  return { complete: !inventoryChanged && pending.length === 0,
    inventoryChanged, pending };
}

export async function checkAccountHibpProgress(binding, { readDirectory, readHead, readCatalog,
  active, now = () => Date.now() },
  storage = sessionStorage) {
  const run = readAccountHibpProgress(binding, storage);
  if (!run) return { complete: false, reason: "not-requested", pending: [] };
  const checked = new Set(run.checked.map(scopeKey));
  const missing = run.scopes.filter(scope => !checked.has(scopeKey(scope)));
  if (missing.length) return { complete: false, reason: "not-checked", pending: missing };
  if (typeof readDirectory !== "function" || typeof readHead !== "function" ||
      typeof readCatalog !== "function" || typeof active !== "function" || !active()) {
    return { complete: false, reason: "interrupted", pending: run.scopes };
  }
  try {
    const catalog = await readCatalog();
    if (!active() || !catalog || catalog.fetchedAt !== run.catalogAt ||
        !currentHibpSnapshot(catalog, now())) {
      return { complete: false, reason: "catalog-changed", pending: run.scopes };
    }
    const before = await readDirectory();
    if (!active()) return { complete: false, reason: "interrupted", pending: run.scopes };
    const personalId = run.scopes.find(scope => scope.kind === "personal").id;
    if (!sameScopes(run.scopes, inventoryHibpAuditScopes(before, personalId))) {
      return { complete: false, reason: "directory-changed", pending: run.scopes };
    }
    const heads = new Map();
    let next = 0;
    await Promise.all(Array.from({ length: Math.min(4, run.scopes.length) }, async () => {
      while (active() && next < run.scopes.length) {
        const scope = run.scopes[next++];
        let head = null;
        try { head = await readHead(scope); }
        catch { /* An unavailable or unauthorized scope stays pending. */ }
        heads.set(scopeKey(scope), head);
      }
    }));
    if (!active()) return { complete: false, reason: "interrupted", pending: run.scopes };
    const after = await readDirectory();
    const finalCatalog = await readCatalog();
    if (!active() || !finalCatalog || finalCatalog.fetchedAt !== run.catalogAt ||
        !currentHibpSnapshot(finalCatalog, now())) {
      return { complete: false, reason: "catalog-changed", pending: run.scopes };
    }
    if (JSON.stringify(readAccountHibpProgress(binding, storage)) !== JSON.stringify(run)) {
      return { complete: false, reason: "interrupted", pending: run.scopes };
    }
    const result = reconcileAccountHibpProgress(run, after, heads);
    return { ...result, reason: result.inventoryChanged ? "directory-changed" :
      result.complete ? "complete" : "changed" };
  } catch {
    return { complete: false, reason: "unavailable", pending: run.scopes };
  }
}
