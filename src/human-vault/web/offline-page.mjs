
import { openItemSecret, openItemSummary, unlockKey } from "./crypto.mjs";
import { canUnlockOffline, installOfflineShell, offlineExclusive, offlineWindowMs,
  readOffline, removeOffline, saveOffline, suspendOfflineUnlock } from "./offline-cache.mjs";
import { checkConnection, draftVersion, OfflineRequestError, readOfflineRows,
  sealDraft, synchronizeDrafts } from "./offline-sync.mjs";
import { createVaultAutoLock } from "./vault-lock.mjs";

const byId = id => document.getElementById(id);
const status = message => { byId("status").textContent = message; };
const fields = ["title", "username", "website", "password"];
const changes = new BroadcastChannel("openpass-offline-vault");
let key;
let profile;
let selected;
let epoch = 0;
let busy = false;
let deadline;
const autoLock = createVaultAutoLock(() => startLocked(true, "Offline vault locked after inactivity."));

class AccessError extends Error {}

function clearEditor() {
  selected = undefined;
  byId("editor").reset();
  byId("password").type = "password";
  byId("show-password").textContent = "Show password";
  byId("editor").hidden = true;
  byId("empty-selection").hidden = false;
  byId("editor-note").textContent = "";
}

function lock() {
  autoLock.stop();
  epoch++;
  key = undefined;
  profile = undefined;
  clearTimeout(deadline);
  clearEditor();
  byId("offline-unlock").reset();
  byId("passphrase").removeAttribute("aria-invalid");
  byId("items").replaceChildren();
  byId("drafts").replaceChildren();
  byId("unlocked").hidden = true;
  byId("locked").hidden = false;
}


function sameVaultId(first, second) {
  return first && second && first.id === second.id;
}

function sameVault(first, second) {
  return sameVaultId(first, second) && first.key.salt === second.key.salt &&
    first?.key?.wrapped?.data === second?.key?.wrapped?.data && first?.key?.wrapped?.iv === second?.key?.wrapped?.iv;
}

function signInRequired(error) {
  return error instanceof OfflineRequestError && [401, 403].includes(error.status);
}


async function suspendOffline() {
  if (await suspendOfflineUnlock()) changes.postMessage("lock");
}

async function configureLocked(active, lockMessage) {
  byId("offline-unlock").hidden = true;
  byId("sign-in-link").hidden = true;
  const cached = await readOffline();
  if (!active()) return;
  byId("forget").hidden = !cached;
  try {
    const online = await checkConnection();
    if (!active()) return;
    if (cached && online && !sameVault(cached.vault, online.vault)) {
      await suspendOffline();
      if (!active()) return;
      if (!sameVaultId(cached.vault, online.vault)) {
        status("This browser profile has an offline copy for another vault. Sign in to that vault to sync its edits.");
        return;
      }
    }
    if (online && !online.vault) {
      status("Create your personal vault from the online vault to enable offline access.");
      return;
    }
    const available = online || canUnlockOffline(cached);
    byId("offline-unlock").hidden = !available;
    byId("unlock").textContent = cached ? "Unlock offline vault" : "Enable offline access";
    status(available ? lockMessage : "Connect and sign in to enable or renew offline access.");
  } catch (error) {
    if (!active()) return;
    if (cached && signInRequired(error)) await suspendOffline();
    if (!active()) return;
    byId("sign-in-link").hidden = !signInRequired(error);
    status(signInRequired(error) ? "Sign in to the same vault to continue." : "The vault service could not be checked.");
  }
}

function focusLocked() {
  if (!byId("offline-unlock").hidden) byId("passphrase").focus();
  else if (!byId("sign-in-link").hidden) byId("sign-in-link").focus();
  else byId("offline-heading").focus();
}

function startLocked(restoreFocus = false, lockMessage = "") {
  lock();
  const started = epoch;
  const active = () => started === epoch;
  void configureLocked(active, lockMessage)
    .catch(() => { if (active()) status("Offline browser storage is unavailable."); })
    .finally(() => { if (active() && restoreFocus) focusLocked(); });
}

function run(operation, failure) {
  return async event => {
    event?.preventDefault();
    if (busy) return;
    busy = true;
    const started = epoch;
    const active = () => started === epoch && autoLock.check();
    status("");
    try {
      await operation(active);
    } catch (error) {
      if (!active()) return;
      if (signInRequired(error)) {
        startLocked(true);
        void suspendOffline().catch(() => {});
        status("Sign in to the same vault to continue. Local edits are still stored.");
      } else {
        status(error instanceof AccessError ? error.message : failure);
      }
    } finally {
      busy = false;
    }
  };
}

function requireAccess(snapshot) {
  if (!canUnlockOffline(snapshot)) throw new AccessError("Offline access has expired. Connect and sign in to continue.");
}

function selectLogin(entry, summary, draft, canEdit) {
  if (busy || !key) return;
  clearEditor();
  selected = { entry, summary, draft, canEdit };
  byId("editor").hidden = false;
  byId("empty-selection").hidden = true;
  byId("editor-title").textContent = summary.title;
  for (const field of fields) byId(field).readOnly = !canEdit;
  for (const field of ["title", "username", "website"]) byId(field).value = summary[field];
  byId("save-local").hidden = !canEdit;
  byId("recover").hidden = !draft?.conflict;
  byId("editor-note").textContent = draft?.conflict
    ? "The online vault could not apply this revision. Your edit is preserved here. Keep it as a separate login to try another sync."
    : "Leave the password blank to keep its saved value.";
  byId(canEdit ? "title" : "show-password").focus();
}

async function loginButton(row, draft, snapshot, vaultKey) {
  const entry = draft ? draftVersion(draft) : row;
  const id = (draft ?? row).id;
  const summary = await openItemSummary(vaultKey, snapshot.vault.id, id, entry);
  const button = document.createElement("button");
  button.type = "button";
  const label = draft?.conflict ? " · Conflict" : draft ? " · Pending sync" : "";
  const canEdit = draft ? !draft.submitted : !snapshot.drafts.some(item => item.id === id);
  button.textContent = summary.title + label;
  button.onclick = () => selectLogin({ id, ...entry }, summary, draft, canEdit);
  const li = document.createElement("li");
  li.append(button);
  return li;
}

async function showUnlocked(active, snapshot, vaultKey, focusId) {
  requireAccess(snapshot);
  const [saved, local] = await Promise.all([
    Promise.all(snapshot.rows.map(row => loginButton(row, null, snapshot, vaultKey))),
    Promise.all(snapshot.drafts.map(draft => loginButton(null, draft, snapshot, vaultKey))),
  ]);
  if (!active()) return;
  requireAccess(snapshot);
  if (!key) autoLock.start();
  key = vaultKey;
  profile = snapshot;
  clearEditor();
  byId("items").replaceChildren(...saved);
  byId("drafts").replaceChildren(...local);
  byId("locked").hidden = true;
  byId("unlocked").hidden = false;
  const until = snapshot.checkedAt + offlineWindowMs;
  byId("expiry").textContent = "Offline access expires " + new Date(until).toLocaleString() + ".";
  clearTimeout(deadline);
  deadline = setTimeout(() => {
    startLocked(true);
    status("Offline access has expired. Connect and sign in to renew it.");
  }, Math.max(0, until - Date.now()));
  byId(focusId).focus();
}

async function onlineSnapshot(cached, online, vaultKey, active) {
  if (!online?.vault || (cached && !sameVaultId(cached.vault, online.vault))) {
    throw new AccessError("Sign in to the same online vault to continue.");
  }
  const rows = await readOfflineRows(online.vault.id, vaultKey);
  if (!active()) return null;

  const { id, key: { salt, wrapped } } = online.vault;
  const snapshot = { vault: { id, key: { salt, wrapped } }, checkedAt: Date.now(), rows, drafts: cached?.drafts ?? [] };
  await saveOffline(snapshot);
  return snapshot;
}


byId("passphrase").oninput = () => byId("passphrase").removeAttribute("aria-invalid");

byId("offline-unlock").onsubmit = run(async active => {
  byId("passphrase").removeAttribute("aria-invalid");
  const passphrase = byId("passphrase").value;
  byId("offline-unlock").reset();
  await offlineExclusive(async () => {
    const cached = await readOffline();
    const online = await checkConnection();
    if (!active()) return;
    const vault = online ? online.vault : cached?.vault;

    if (cached && online && !sameVault(cached.vault, vault)) {
      if (!sameVaultId(cached.vault, vault)) throw new OfflineRequestError(403);
      await saveOffline({ ...cached, checkedAt: null });
    }
    if (!vault) {
      throw new AccessError("Sign in to the same online vault to continue.");
    }
    if (!online) requireAccess(cached);

    let unlocked;
    try {
      unlocked = await unlockKey(vault.id, vault.key, passphrase);
    } catch {
      if (active()) {
        const field = byId("passphrase");
        field.setAttribute("aria-invalid", "true");
        field.focus();
        status("Could not unlock the offline vault. Check the passphrase and try again.");
      }
      return;
    }
    if (!active()) return;
    if (!cached) await installOfflineShell();
    if (!active()) return;
    const snapshot = online ? await onlineSnapshot(cached, online, unlocked, active) : cached;
    if (snapshot && active()) await showUnlocked(active, snapshot, unlocked, "saved-logins");
  });
}, "Could not unlock the offline vault. Check the passphrase and browser storage.");

byId("lock").onclick = () => startLocked(true);
byId("forget").onclick = run(async () => {
  if (!confirm("Remove the encrypted offline copy and discard any unsynced edits from this browser profile?")) return;
  await offlineExclusive(removeOffline);
  changes.postMessage("lock");
  startLocked(true);
}, "Could not remove the offline copy.");

function requireCurrent(snapshot, expected = profile) {
  if (!snapshot || !expected || !sameVault(snapshot.vault, expected.vault)) {
    throw new AccessError("The offline copy changed. Lock and unlock it before continuing.");
  }
}

function revisionMatches(left, right) {
  return left?.version === right.version && left.envelope?.secret.iv === right.envelope.secret.iv;
}

function assertEditCurrent(snapshot, selection) {
  const pending = snapshot.drafts.find(item => item.id === selection.entry.id);
  const current = selection.draft && pending && !pending.submitted ? draftVersion(pending)
    : !selection.draft && !pending ? snapshot.rows.find(item => item.id === selection.entry.id) : null;
  if (!current || !revisionMatches(current, selection.entry)) {
    throw new AccessError("The item changed in another tab. Lock and unlock to refresh it.");
  }
}

byId("show-password").onclick = run(async active => {
  if (!selected || !key) return;
  requireAccess(profile);
  const input = byId("password");
  if (input.type === "text") {
    input.type = "password";
    byId("show-password").textContent = "Show password";
    return;
  }
  if (!input.value) {
    const { password } = await openItemSecret(key, profile.vault.id, selected.entry.id, selected.entry, "login");
    if (!active()) return;
    requireAccess(profile);
    input.value = password;
  }
  input.type = "text";
  byId("show-password").textContent = "Hide password";
}, "Could not open the saved password.");

byId("editor").onsubmit = run(async active => {
  if (!key || !selected?.canEdit) return;
  const { entry, draft, summary: source } = selected;
  const values = Object.fromEntries(fields.map(field => [field, byId(field).value]));
  const { password, ...visible } = values;
  const summary = { ...source, ...visible, title: visible.title.trim() };
  if (!summary.title) throw new AccessError("Enter a title for the login.");
  const vaultKey = key;
  await offlineExclusive(async () => {
    const snapshot = await readOffline();
    if (!active()) return;
    requireCurrent(snapshot);
    requireAccess(snapshot);
    assertEditCurrent(snapshot, selected);
    const secret = password ? { password } : await openItemSecret(vaultKey, snapshot.vault.id, entry.id, entry, "login");
    const next = await sealDraft(vaultKey, snapshot.vault.id, entry.id, draft?.expectedVersion ?? entry.version,
      { summary, secret });
    if (!active()) return;
    requireAccess(snapshot);
    snapshot.drafts = [...snapshot.drafts.filter(item => item.id !== next.id), next];
    await saveOffline(snapshot);
    if (active()) {
      await showUnlocked(active, snapshot, vaultKey, "local-edits");
      if (active()) status("Encrypted edit saved on this browser. Sync when connected.");
    }
  });
}, "Could not save the local edit.");

byId("sync").onclick = run(async active => {
  if (!key) return;
  const vaultKey = key;
  await offlineExclusive(async () => {
    const snapshot = await readOffline();
    const online = await checkConnection();
    if (!active()) return;
    requireCurrent(snapshot);
    if (!online) throw new AccessError("Connect to the vault service to sync. Local edits are still stored.");
    if (!sameVault(snapshot.vault, online.vault)) {
      throw new OfflineRequestError(403);
    }

    requireAccess(profile);
    await synchronizeDrafts(snapshot, online, saveOffline, active);
    if (!active()) return;
    const refreshed = await onlineSnapshot(snapshot, online, vaultKey, active);
    if (!active() || !refreshed) return;
    const hasConflicts = refreshed.drafts.some(item => item.conflict);
    await showUnlocked(active, refreshed, vaultKey, hasConflicts ? "local-edits" : "sync");
    if (active()) status(hasConflicts
      ? "Sync finished. Review the preserved conflicts under Local edits."
      : "Synced with the online vault.");
  });
}, "Could not finish sync. Local edits are still stored for retry.");

byId("recover").onclick = run(async active => {
  if (!key || !selected?.draft?.conflict) return;
  const { draft, entry, summary } = selected;
  const vaultKey = key;
  await offlineExclusive(async () => {
    const snapshot = await readOffline();
    if (!active()) return;
    requireCurrent(snapshot);
    requireAccess(snapshot);
    const stored = snapshot.drafts.find(item => item.id === draft.id && item.conflict);
    if (!stored || !revisionMatches(draftVersion(stored), entry)) {
      throw new AccessError("The conflict changed in another tab. Lock and unlock to refresh it.");
    }
    const secret = await openItemSecret(vaultKey, snapshot.vault.id, entry.id, entry, "login");
    const copy = await sealDraft(vaultKey, snapshot.vault.id, crypto.randomUUID(), 0, { summary, secret });
    if (!active()) return;
    requireAccess(snapshot);
    snapshot.drafts = [...snapshot.drafts.filter(item => item.id !== draft.id), copy];
    await saveOffline(snapshot);
    if (active()) {
      await showUnlocked(active, snapshot, vaultKey, "local-edits");
      if (active()) status("Separate login saved locally. Sync to add it to the online vault.");
    }
  });
}, "Could not keep the local edit as a separate login.");


changes.onmessage = event => {
  if (["lock", "rotation", "sign-out"].includes(event.data)) startLocked(!byId("unlocked").hidden);
};
window.addEventListener("online", () => startLocked(!byId("unlocked").hidden));
window.addEventListener("pagehide", lock);
window.addEventListener("pageshow", event => { if (event.persisted) startLocked(); });
startLocked();
