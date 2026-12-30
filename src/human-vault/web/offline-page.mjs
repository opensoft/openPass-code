
import { AttachmentError, openAttachment, openItemSecret, openItemSummary, unlockKey } from "./crypto.mjs";
import { createItemControl, downloadFile } from "./item-controls.mjs";
import { itemTypes } from "./item-types.mjs";
import { canUnlockOffline, installOfflineShell, offlineExclusive, offlineWindowMs,
  purgeTravelCopy, readOffline, removeOffline, saveOffline, suspendOfflineUnlock, travelExcludes } from "./offline-cache.mjs";
import { checkConnection, checkOfflineDevice, draftVersion, enrollOfflineDevice, listOfflineDevices,
  OfflineAccessDisabledError, OfflineRequestError, readOfflineRows, readTravelPolicy, removeOfflineDevice, sealDraft,
  synchronizeDrafts,
} from "./offline-sync.mjs";
import { createVaultAutoLock } from "./vault-lock.mjs";

const byId = id => document.getElementById(id);
const status = message => { byId("status").textContent = message; };
const changes = new BroadcastChannel("openpass-offline-vault");
let key;
let profile;
// Only in memory. Neither the offline copy nor a tab notice carries a session proof.
let sessionProof;
let selected;
let epoch = 0;
let busy = false;
let deviceCheck;
let wasOffline = false;
const deviceCheckMs = 30_000;
const expiredMessage = "Offline access has expired. Connect and sign in to renew it.";
const autoLock = createVaultAutoLock(reason => {
  if (reason === "background") startLocked(false, "Offline vault locked in the background.");
  else startLocked(true, reason === "expired" ? expiredMessage : "Offline vault locked after inactivity.");
});

class AccessError extends Error {}
class DeviceRemovedError extends Error {}

function clearEditor() {
  selected = undefined;
  byId("editor").reset();
  byId("editor-title").textContent = "Item";
  byId("offline-visible-fields").replaceChildren();
  byId("offline-protected-fields").replaceChildren();
  byId("editor").hidden = true;
  byId("empty-selection").hidden = false;
  byId("editor-note").textContent = "";
}

function lock() {
  autoLock.stop();
  epoch++;
  key = undefined;
  profile = undefined;
  sessionProof = undefined;
  wasOffline = false;
  clearInterval(deviceCheck);
  clearEditor();
  byId("offline-unlock").reset();
  byId("passphrase").removeAttribute("aria-invalid");
  byId("items").replaceChildren();
  byId("drafts").replaceChildren();
  byId("expiry").textContent = "";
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

async function suspendAndLock() {
  lock();
  const stopped = epoch;
  try {
    await suspendOffline();
  } finally {
    if (epoch === stopped) startLocked(true);
  }
}

function travelDenied(error) {
  return error instanceof OfflineRequestError && error.status === 423;
}

async function discardTravelCopy(policy, announce) {
  const removed = await purgeTravelCopy(policy);
  if (removed && announce) broadcastTravel(policy);
  return removed;
}

function broadcastTravel({ vaultId, generation, restricted }) {
  changes.postMessage({ type: "travel", vaultId, generation, restricted });
}

async function showRestricted(active, known, announce = true) {
  byId("offline-unlock").hidden = true;
  byId("sign-in-link").hidden = true;
  byId("trusted-browsers").hidden = true;
  byId("browser-list").replaceChildren();
  status("This vault is unavailable during travel.");
  // A denial still withdraws local unlock when its policy metadata is unavailable.
  if (!known) await suspendOffline();
  const policy = known ?? await readTravelPolicy().catch(() => undefined);
  await discardTravelCopy(policy, announce);
  const remaining = await readOffline();
  if (active()) byId("forget").hidden = !remaining;
}

async function lockForTravel(policy, announce = true) {
  const excluded = travelExcludes(profile, policy);
  if (announce && excluded) {
    broadcastTravel(policy);
    announce = false;
  }
  lock();
  const stopped = epoch;
  const active = () => stopped === epoch;
  try {
    if (policy?.restricted || !policy) await showRestricted(active, policy, announce);
    else {
      const removed = await discardTravelCopy(policy, announce);
      // Another tab may have purged our snapshot first. Do not prompt over a replacement.
      const copyGone = removed || (excluded && !(await readOffline()));
      if (active()) startLocked(true, copyGone ? "The previous offline copy was removed. Enroll again to enable offline access." : "");
    }
  } catch {
    if (active()) status("Vault locked. Offline browser storage could not be checked.");
  }
}

function renderDevices(devices, cached, online) {
  const list = byId("browser-list");
  list.replaceChildren();
  for (const device of devices) {
    const id = device.id.slice(-8);
    const description = (device.id === cached?.device?.id ? "This browser" : "Browser") + " " + id;
    const row = document.createElement("li");
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = "Remove " + description.toLowerCase();
    button.onclick = run(async active => {
      if (!confirm("Remove " + description.toLowerCase() + " from trusted offline access?")) return;
      await removeOfflineDevice(online, device.id);
      if (device.id === cached?.device?.id) await suspendAndLock();
      else if (active()) startLocked(true);
    }, "Could not remove that trusted browser.");
    row.append(description + " · Added " + new Date(device.enrolledAt).toLocaleString() + " ", button);
    list.append(row);
  }
  byId("trusted-browsers").hidden = devices.length === 0;
}

async function configureLocked(active, lockMessage) {
  byId("offline-unlock").hidden = true;
  byId("sign-in-link").hidden = true;
  byId("trusted-browsers").hidden = true;
  byId("browser-list").replaceChildren();
  const cached = await readOffline();
  if (!active()) return;
  byId("forget").hidden = !cached;
  try {
    const online = await checkConnection(cached);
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
    const enrolled = online ? await checkOfflineDevice(online.vault.id, cached?.device) : false;
    if (!active()) return;
    const removed = Boolean(online && cached?.device && !enrolled);
    if (removed) {
      await suspendOffline();
      if (!active()) return;
    }
    if (online) {
      const devices = await listOfflineDevices(online.vault.id);
      if (!active()) return;
      renderDevices(devices, cached, online);
    }
    const available = online || canUnlockOffline(cached);
    const enroll = Boolean(online && !enrolled);
    const button = byId("unlock");
    button.dataset.enroll = String(enroll);
    const enrollLabel = removed ? "Enroll this browser again" : "Enable offline access";
    button.textContent = enroll ? enrollLabel : "Unlock offline vault";
    byId("offline-unlock").hidden = !available;
    const accessMessage = lockMessage || (available ? "" : "Connect and sign in to enable or renew offline access.");
    status(removed ? "This browser was removed from trusted offline access. Enroll it again to use its encrypted local edits."
      : accessMessage);
  } catch (error) {
    if (!active()) return;
    if (travelDenied(error)) {
      if (error.policy && !error.policy.restricted) await lockForTravel(error.policy);
      else await showRestricted(active, error.policy);
      return;
    }
    if (cached && signInRequired(error)) await suspendOffline();
    if (!active()) return;
    if (error instanceof OfflineAccessDisabledError) {
      status("Offline access is disabled for this deployment. Open the online vault to continue.");
      return;
    }
    byId("sign-in-link").hidden = !signInRequired(error);
    const message = signInRequired(error) ? "Sign in to the same vault to continue." : "The vault service could not be checked.";
    status(lockMessage ? lockMessage + " " + message : message);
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

// An offline tab may miss the online event. Use the same lock path before
// the next action or device check if the browser reports a transition.
function checkLock() {
  if (!autoLock.check()) return false;
  if (!profile) return true;
  if (!navigator.onLine) wasOffline = true;
  else if (wasOffline) {
    startLocked(true);
    return false;
  }
  return true;
}

function run(operation, failure) {
  return async event => {
    event?.preventDefault();
    if (busy || !checkLock()) return;
    busy = true;
    const started = epoch;
    const active = () => started === epoch && checkLock();
    status("");
    try {
      await operation(active);
    } catch (error) {
      if (!active()) return;
      if (travelDenied(error)) {
        await lockForTravel(error.policy);
      } else if (error instanceof DeviceRemovedError || signInRequired(error)) {
        await suspendAndLock().catch(() => status("Offline browser storage is unavailable."));
      } else {
        status(error instanceof AccessError || error instanceof AttachmentError ? error.message : failure);
      }
    } finally {
      busy = false;
    }
  };
}

function requireAccess(snapshot) {
  if (!canUnlockOffline(snapshot)) throw new AccessError("Offline access has expired. Connect and sign in to continue.");
}

function itemField(field, value, canEdit, allowEmpty = false) {
  const label = document.createElement("label");
  const control = createItemControl(field);
  control.id = field.name;
  control.autocomplete = field.name === "password" ? "new-password" : "off";
  control.value = value ?? "";
  control.required = Boolean(canEdit && field.required && !allowEmpty);
  if (control instanceof HTMLSelectElement) control.disabled = !canEdit;
  else control.readOnly = !canEdit;
  label.append(field.label, control);
  return label;
}

function selectItem(entry, summary, draft, canEdit) {
  if (busy || !key || !checkLock()) return;
  clearEditor();
  selected = { entry, summary, draft, canEdit };
  const login = summary.type === "login";
  const definition = itemTypes[summary.type];
  const reveal = byId("show-protected");
  byId("editor").hidden = false;
  byId("empty-selection").hidden = true;
  byId("editor-title").textContent = summary.title;
  byId("title").value = summary.title;
  byId("title").readOnly = !canEdit;
  byId("offline-visible-fields").replaceChildren(...definition.visible.map(field => itemField(field, summary[field.name], canEdit)));
  if (login) byId("offline-protected-fields").append(itemField(definition.protected[0], "", canEdit, true));
  reveal.hidden = false;
  reveal.textContent = login ? "Show password" : "Show protected fields";
  byId("download-attachment").hidden = !entry.attachment;
  byId("offline-attachment-label").hidden = !canEdit;
  byId("offline-attachment-caption").textContent = entry.attachment ? "Replace attachment (optional)" : "Add attachment (optional)";
  byId("save-local").hidden = !canEdit;
  byId("recover").hidden = !draft?.conflict;
  byId("editor-note").textContent = draft?.conflict
    ? "The online vault could not apply this revision. Your edit is preserved here. Keep it as a separate item to try another sync."
    : login ? "Leave the password blank to keep its saved value." : "Show protected fields to view or edit them.";
  byId(canEdit ? "title" : "show-protected").focus();
}

async function itemButton(row, draft, snapshot, vaultKey) {
  const entry = draft ? draftVersion(draft) : row;
  const id = (draft ?? row).id;
  const summary = await openItemSummary(vaultKey, snapshot.vault.id, id, entry);
  const button = document.createElement("button");
  button.type = "button";
  const label = draft?.conflict ? " · Conflict" : draft ? " · Pending sync" : "";
  const canEdit = draft ? !draft.submitted : !snapshot.drafts.some(item => item.id === id);
  button.textContent = summary.title + label;
  button.onclick = () => selectItem({ id, ...entry }, summary, draft, canEdit);
  const li = document.createElement("li");
  li.append(button);
  return li;
}

async function checkOpenDevice(sessionNotice = false) {
  if (!profile || !checkLock()) return;
  const snapshot = profile;
  const opened = epoch;
  try {
    // A tab can miss a sign-in notice, and the local vault may be reachable
    // even when navigator.onLine is false. Ask the service about this session.
    const online = await checkConnection(snapshot, sessionProof);
    if (opened !== epoch) return;
    if (!online) {
      if (sessionNotice) startLocked(true);
      return;
    }
    if (!sessionProof) return startLocked(true);
    const authorized = sameVault(snapshot.vault, online.vault) &&
      await checkOfflineDevice(snapshot.vault.id, snapshot.device);
    if (!authorized && opened === epoch) await suspendAndLock();
  } catch (error) {
    if (opened !== epoch) return;
    if (travelDenied(error)) await lockForTravel(error.policy);
    else if (signInRequired(error)) await suspendAndLock().catch(() => status("Offline browser storage is unavailable."));
    else if (sessionNotice) startLocked(true);
  }
}

async function showUnlocked(active, snapshot, vaultKey, focusId) {
  requireAccess(snapshot);
  const [saved, local] = await Promise.all([
    Promise.all(snapshot.rows.map(row => itemButton(row, null, snapshot, vaultKey))),
    Promise.all(snapshot.drafts.map(draft => itemButton(null, draft, snapshot, vaultKey))),
  ]);
  if (!active()) return;
  requireAccess(snapshot);
  if (!key) {
    autoLock.start();
    deviceCheck = setInterval(checkOpenDevice, deviceCheckMs);
  }
  key = vaultKey;
  profile = snapshot;
  if (!navigator.onLine) wasOffline = true;
  const until = snapshot.checkedAt + offlineWindowMs;
  if (!autoLock.setAccessDeadline(until)) return;
  clearEditor();
  byId("items").replaceChildren(...saved);
  byId("drafts").replaceChildren(...local);
  byId("locked").hidden = true;
  byId("unlocked").hidden = false;
  byId("expiry").textContent = "Offline access expires " + new Date(until).toLocaleString() + ".";
  byId(focusId).focus();
}

async function refreshDevice(online, device) {
  if (device) {
    if (!await checkOfflineDevice(online.vault.id, device)) throw new DeviceRemovedError();
    return device;
  }
  try {
    return await enrollOfflineDevice(online);
  } catch (error) {
    if (error instanceof OfflineRequestError && error.status === 409) {
      throw new AccessError("Remove a trusted browser before enrolling another.");
    }
    throw error;
  }
}

async function onlineSnapshot(cached, online, vaultKey, existingDevice, active) {
  if (!online?.vault || (cached && !sameVaultId(cached.vault, online.vault))) {
    throw new AccessError("Sign in to the same online vault to continue.");
  }
  const { id, key: { salt, wrapped } } = online.vault;
  const rows = await readOfflineRows(id, vaultKey, active);
  if (!active()) return null;

  const device = await refreshDevice(online, existingDevice);
  // Retain an enrollment whose request completed even if the current view locked while waiting.
  // A closed view must not renew offline access, but the owner can unlock it again when connected.
  const snapshot = {
    vault: { id, key: { salt, wrapped } }, device: { id: device.id, proof: device.proof },
    checkedAt: active() ? Date.now() : null, travelGeneration: online.travel.generation, rows, drafts: cached?.drafts ?? [],
  };
  await saveOffline(snapshot);
  return snapshot;
}


async function suspendOutdatedSnapshot(cached, online) {
  if (!cached || !online || sameVault(cached.vault, online.vault)) return;
  if (!sameVaultId(cached.vault, online.vault)) throw new OfflineRequestError(403);
  await saveOffline({ ...cached, checkedAt: null });
}

byId("passphrase").oninput = () => byId("passphrase").removeAttribute("aria-invalid");

byId("offline-unlock").onsubmit = run(async active => {
  byId("passphrase").removeAttribute("aria-invalid");
  const passphrase = byId("passphrase").value;
  const allowEnrollment = byId("unlock").dataset.enroll === "true";
  byId("offline-unlock").reset();
  await offlineExclusive(async () => {
    const cached = await readOffline();
    const online = await checkConnection(cached);
    if (!active()) return;
    sessionProof = online?.csrf;
    const vault = online ? online.vault : cached?.vault;

    await suspendOutdatedSnapshot(cached, online);
    if (!vault) {
      throw new AccessError("Sign in to the same online vault to continue.");
    }
    if (!online) requireAccess(cached);
    const enrolled = online && await checkOfflineDevice(vault.id, cached?.device);
    if (!active()) return;
    if (online && !enrolled && !allowEnrollment) throw new DeviceRemovedError();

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
    if (online) await installOfflineShell();
    if (!active()) return;
    const snapshot = online ? await onlineSnapshot(cached, online, unlocked, enrolled ? cached.device : null, active) : cached;
    if (snapshot && active()) await showUnlocked(active, snapshot, unlocked, "saved-items");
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
  if (!snapshot || !expected || snapshot.device?.id !== expected.device?.id || !sameVault(snapshot.vault, expected.vault)) {
    throw new AccessError("The offline copy changed. Lock and unlock it before continuing.");
  }
}

function revisionMatches(left, right) {
  return left?.version === right.version && left.envelope?.secret.iv === right.envelope.secret.iv;
}

function assertEditCurrent(snapshot, selection) {
  const pending = snapshot.drafts.find(item => item.id === selection.entry.id);
  let current;
  if (selection.draft && pending && !pending.submitted) current = draftVersion(pending);
  if (!selection.draft && !pending) current = snapshot.rows.find(item => item.id === selection.entry.id);
  if (!current || !revisionMatches(current, selection.entry)) {
    throw new AccessError("The item changed in another tab. Lock and unlock to refresh it.");
  }
}

const otpLinkNames = new Set(["linkedLoginId", "linkedAccount", "linkedOrigin"]);

byId("show-protected").onclick = run(async active => {
  if (!selected || !key) return;
  requireAccess(profile);
  const { entry, summary, canEdit } = selected;
  const reveal = byId("show-protected");
  if (summary.type !== "login") {
    const secret = await openItemSecret(key, profile.vault.id, entry.id, entry, summary.type);
    if (!active()) return;
    requireAccess(profile);
    const controls = itemTypes[summary.type].protected.filter(field => !otpLinkNames.has(field.name)).map(field => {
      const shownField = field.control === "password" ? { ...field, control: "text" } : field;
      return itemField(shownField, secret[field.name], canEdit);
    });
    byId("offline-protected-fields").replaceChildren(...controls);
    reveal.hidden = true;
    controls[0].lastElementChild.focus();
    return;
  }

  const input = byId("password");
  if (input.type === "text") {
    input.type = "password";
    reveal.textContent = "Show password";
    return;
  }
  if (!input.value) {
    const { password } = await openItemSecret(key, profile.vault.id, selected.entry.id, selected.entry, "login");
    if (!active()) return;
    requireAccess(profile);
    input.value = password;
  }
  input.type = "text";
  reveal.textContent = "Hide password";
}, "Could not open the protected fields.");

byId("download-attachment").onclick = run(async active => {
  const entry = selected?.entry;
  if (!key || !entry?.attachment) return;
  requireAccess(profile);
  const file = await openAttachment(key, profile.vault.id, entry.id, entry.version, entry.attachment);
  try {
    if (!active()) return;
    requireAccess(profile);
    downloadFile(file.data, "application/octet-stream", file.name);
  } finally {
    file.data.fill(0);
  }
}, "Could not download the attachment.");

byId("editor").onsubmit = run(async active => {
  if (!key || !selected?.canEdit) return;
  const { entry, draft, summary: source } = selected;
  const definition = itemTypes[source.type];
  const summary = { ...source, title: byId("title").value.trim() };
  if (!summary.title) throw new AccessError("Enter a title for the item.");
  for (const { name, optional } of definition.visible) {
    const value = byId(name).value.trim();
    if (value || !optional) summary[name] = value;
    else delete summary[name];
  }
  const first = byId(definition.protected[0].name);
  const retainSecret = !first || (source.type === "login" && !first.value);
  const editedSecret = retainSecret ? undefined
    : Object.fromEntries(definition.protected.filter(field => !otpLinkNames.has(field.name))
      .map(({ name }) => [name, byId(name).value]));
  const attachmentSource = byId("offline-attachment").files[0] ?? (entry.attachment ? entry : undefined);
  const vaultKey = key;
  await offlineExclusive(async () => {
    const snapshot = await readOffline();
    if (!active()) return;
    requireCurrent(snapshot);
    requireAccess(snapshot);
    assertEditCurrent(snapshot, selected);
    const originalSecret = await openItemSecret(vaultKey, snapshot.vault.id, entry.id, entry, source.type);
    const secret = editedSecret && source.type === "one-time-code"
      ? { ...editedSecret, ...Object.fromEntries(Object.entries(originalSecret)
        .filter(([name]) => otpLinkNames.has(name))) }
      : editedSecret ?? originalSecret;
    const next = await sealDraft(vaultKey, snapshot.vault.id, entry.id, draft?.expectedVersion ?? entry.version,
      { summary, secret }, attachmentSource);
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
    const online = await checkConnection(profile, sessionProof);
    if (!active()) return;
    requireCurrent(snapshot);
    if (!online) throw new AccessError("Connect to the vault service to sync. Local edits are still stored.");
    if (!sessionProof) return startLocked(true);
    if (!sameVault(snapshot.vault, online.vault)) {
      throw new OfflineRequestError(403);
    }

    if (!await checkOfflineDevice(snapshot.vault.id, snapshot.device)) throw new DeviceRemovedError();
    requireAccess(profile);
    await synchronizeDrafts(snapshot, online, saveOffline, active);
    if (!active()) return;
    const refreshed = await onlineSnapshot(snapshot, online, vaultKey, snapshot.device, active);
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
    const secret = await openItemSecret(vaultKey, snapshot.vault.id, entry.id, entry, summary.type);
    const copy = await sealDraft(vaultKey, snapshot.vault.id, crypto.randomUUID(), 0, { summary, secret },
      entry.attachment ? entry : undefined);
    if (!active()) return;
    requireAccess(snapshot);
    snapshot.drafts = [...snapshot.drafts.filter(item => item.id !== draft.id), copy];
    await saveOffline(snapshot);
    if (active()) {
      await showUnlocked(active, snapshot, vaultKey, "local-edits");
      if (active()) status("Separate item saved locally. Sync to add it to the online vault.");
    }
  });
}, "Could not keep the local edit as a separate item.");


changes.onmessage = event => {
  if (event.data === "session-opened") {
    if (profile && sessionProof) void checkOpenDevice(true);
    else startLocked(!byId("unlocked").hidden);
  } else if (event.data?.type === "travel") {
    const { vaultId, generation, restricted } = event.data;
    const policy = { vaultId, generation, restricted };
    if (vaultId && (!profile || travelExcludes(profile, policy))) {
      void lockForTravel(policy, false);
    }
  } else if (["lock", "rotation", "sign-out"].includes(event.data)) {
    startLocked(!byId("unlocked").hidden);
  }
};
window.addEventListener("offline", () => { if (profile) wasOffline = true; });
window.addEventListener("online", () => startLocked(!byId("unlocked").hidden));
window.addEventListener("pagehide", lock);
window.addEventListener("pageshow", event => { if (event.persisted) startLocked(); });
startLocked();
