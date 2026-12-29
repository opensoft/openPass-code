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
  storage = sessionStorage) {
  if (typeof binding !== "string" || !/^[0-9a-f]{64}$/.test(binding) || !validTime(now) ||
      !Array.isArray(scopes) || !scopes.some(scope => scope.kind === "personal") ||
      scopes.filter(scope => scope.kind === "personal").length !== 1 ||
      scopes.length > 128 || scopes.some(scope => !validScope(scope)) ||
      new Set(scopes.map(scopeKey)).size !== scopes.length) {
    throw new TypeError("Invalid account audit inventory");
  }
  const run = { version: 1, binding, startedAt: now, catalogAt: null,
    scopes: scopes.map(({ kind, id }) => ({ kind, id })), checked: [] };
  storage.setItem(storageKey, JSON.stringify(run));
  return run;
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

export function accountHibpProgressMessage(run) {
  if (!run) return "";
  const remaining = run.scopes.length - run.checked.length;
  return remaining
    ? ` Account-wide audit in progress: ${run.checked.length} of ${run.scopes.length} scopes checked; ${remaining} pending. Open Vaults to choose each pending scope and run its audit.`
    : " All scopes were checked. Final directory and inventory reconciliation is still required before account-wide completion.";
}
