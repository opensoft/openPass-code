import { createKey, unlockKey, sealItem, openItemSummary, openItemSecret } from "./crypto.mjs";
import { createVaultAutoLock } from "./vault-lock.mjs";
import { createVaultPicker } from "./vault-picker.mjs";
import { installSignOut } from "./vault-sign-out.mjs";
import { decideSharedIncidentInbox, paintScopedIncidentHistory, paintScopedIncidentTimeline, readSharedIncidentHistory,
  readSharedIncidentTimeline } from "./scoped-incident-history.mjs";
import { rotateSharedIncidentVault } from "./shared-incident-rotation.mjs";
import { readSharedBreachCoverage, runManualSharedHibpAudit,
  saveSharedIncidentNoticeChoice } from "./shared-hibp-audit.mjs";
import { canOpenSharedIncidentReview, deliverSharedIncidentNotice } from "./shared-incident-delivery.mjs";
import { clearIncidentReviewHint, incidentReviewHintPending } from "./incident-review-route.mjs";
import { breachAlertAllowed } from "./breach-monitoring.mjs";
import { androidIncidentPermissionStatus, androidIncidentTargetId, browserIncidentTargetId,
  installBrowserIncidentWorker, requestAndroidIncidentPermission,
  requestBrowserIncidentPermission } from "./incident-notifications.mjs";
import { scopedHibpAuditStatus } from "./hibp-audit.mjs";
import { accountAuditSessionBinding, accountHibpProgressMessage,
  clearAccountHibpProgress, creditHistoricalScheduledHibpScope, currentScheduledPersonalHead,
  pendingScheduledHibpScope, readAccountHibpProgress, recordAccountHibpScope } from
  "./account-hibp-progress.mjs";

const byId = id => document.getElementById(id);
const status = text => { byId("status").textContent = text; };
const basePath = "/v1/shared-vaults";
const householdPath = "/v1/household-vaults";
function vaultPath(id) {
  const choice = choices.find(entry => entry.id === id);
  if (!choice) throw new RequestError(403);
  return (choice.family ? householdPath : basePath) + "/" + encodeURIComponent(id);
}
const accessChanges = new BroadcastChannel("openpass-offline-vault");
const recheckMs = 15_000;
const canManage = role => role === "owner" || role === "manager";
const canEdit = role => canManage(role) || role === "editor";
const canWrite = current => canEdit(current.role) && !current.rotationRequired;

let session;
let accountAuditBinding;
let view;
let selected;
let editing;
let busy = false;
let epoch = 0;
let accessTimer;
let accessCheck = 0;
let observedOnline = false;
let generatedReplacementCode = "";
let incidentAuditController;
const noticeDeliveryRunning = new WeakSet();
const disconnected = "Shared vault locked while disconnected.";
const autoLock = createVaultAutoLock(reason => {
  if (reason === "expired") {
    signedOut("Your session ended. Sign in again.");
    byId("sign-in-link").focus();
  } else if (reason === "background") {
    if (session) lockWithMessage("Shared vault locked in the background.", false);
  } else {
    lockWithMessage("Shared vault locked after inactivity.");
  }
});

class RequestError extends Error {
  constructor(code) {
    super("Shared vault request failed");
    this.code = code;
  }
}

async function api(path, method = "GET", payload) {
  const headers = payload === undefined ? {} : { "Content-Type": "application/json" };
  if (session?.csrf) headers["X-CSRF-Token"] = session.csrf;
  const response = await fetch(path, { method, headers, keepalive: path === "/v1/sign-out", cache: "no-store", redirect: "error",
    signal: AbortSignal.timeout(5000), body: payload === undefined ? undefined : JSON.stringify(payload) });
  if (!response.ok) throw new RequestError(response.status);
  return response.json();
}

function redact() {
  byId("secret").hidden = true;
  byId("revealed").textContent = "";
  byId("reveal").setAttribute("aria-expanded", "false");
  byId("reveal").textContent = "Reveal password";
}

function closeEditor() {
  editing = undefined;
  byId("login-audience").textContent = "";
  byId("login-audience").hidden = true;
  byId("title").removeAttribute("aria-describedby");
  byId("item-form").reset();
  byId("item-form").hidden = true;
}

function resetRotation() {
  generatedReplacementCode = "";
  byId("rotation-form").reset();
  byId("rotate").disabled = true;
  byId("rotation").open = false;
}

function lock() {
  byId("security-review-vault").disabled = true;
  incidentAuditController?.abort();
  incidentAuditController = undefined;
  directory.clear();
  byId("vaults-view").close();
  epoch++;
  autoLock.stop({ keepAccessDeadline: Boolean(session) });
  clearInterval(accessTimer);
  view = undefined;
  observedOnline = false;
  selected = undefined;
  closeEditor();
  redact();
  byId("items").replaceChildren();
  byId("incident-history").replaceChildren();
  byId("incident-audit-status").textContent = "";
  byId("incident-notice-choice").hidden = true;
  byId("incident-notice-status").textContent = "";
  byId("incidents").open = false;
  byId("members").replaceChildren();
  byId("member-form").reset();
  byId("membership").open = false;
  resetRotation();
  byId("rotation").hidden = true;
  byId("rotation-needed").hidden = true;
  byId("detail").hidden = true;
  for (const id of ["item-title", "username", "website", "vault-title"]) byId(id).textContent = "";
  byId("unlock-form").reset();
  byId("create-form").reset();
  destinationNotice();
  byId("create").disabled = true;
  byId("creation").open = false;
  byId("unlocked").hidden = true;
  byId("locked").hidden = !session;
  byId("lock").hidden = true;
}

function lockWithMessage(message, restoreFocus = true) {
  const previous = view?.id;
  lock();
  if (previous) byId("vault").value = previous;
  if (session && restoreFocus) byId("vault").focus();
  status(message);
}

function signedOut(message) {
  clearAccountHibpProgress();
  accountAuditBinding = undefined;
  session = undefined;
  lock();
  byId("security-review-return").hidden = true;
  choices = [];
  renderDestinations(null, []);
  byId("vault").replaceChildren();
  byId("vaults-button").hidden = true;
  byId("sign-out").hidden = true;
  byId("sign-in").hidden = false;
  status(message);
}

function handleFailure(error, fallback) {
  if (error instanceof RequestError && error.code === 401) {
    signedOut("Your session ended. Sign in again.");
  } else if (error instanceof RequestError && [403, 423].includes(error.code)) {
    lockWithMessage("This shared vault action was denied. Refresh the vault list to check your access.");
  } else if (error instanceof RequestError && error.code === 409) {
    if (view?.family && !byId("item-form").hidden) {
      lockWithMessage("The Family save was declined. Unlock and check the latest login, recipients and vault limits.");
    } else {
      status("The record changed or the request exceeded a vault limit. Refresh to check its current state.");
    }
  } else {
    status(fallback);
  }
}

// Some browsers can miss the offline event. Detect a transition during a
// shared operation even on a page that has not yet reached its next poll.
// A private network can serve the vault without reporting internet access.
function checkConnection() {
  if (navigator.onLine) observedOnline = true;
  else if (observedOnline) {
    lockWithMessage(disconnected);
    return false;
  }
  return true;
}

function run(operation, failure) {
  return async event => {
    event?.preventDefault();
    if (!session || busy || !autoLock.check()) return;
    if (!view) observedOnline = navigator.onLine;
    if (!checkConnection()) return;
    const started = epoch;
    const active = () => started === epoch && autoLock.check() && checkConnection();
    busy = true;
    byId("security-review-vault").disabled = true;
    status("");
    try {
      await operation(active);
    } catch (error) {
      if (active()) handleFailure(error, failure);
    } finally {
      busy = false;
      byId("security-review-vault").disabled = !view || byId("unlocked").hidden;
    }
  };
}

const vaultLabel = ({ id, role, business, group, family }) => {
  const name = family ? "Family · " + family + " · " + group : "Shared vault";
  const scope = business ? business + " · " + group + " · " : "";
  return scope + name + " " + id.slice(-8) + " · " + role;
};

async function directoryChoices() {
  const { businesses, shared, household, family } = await api("/v1/vault-directory");
  const vaults = businesses.flatMap(business => business.vaults.map(vault =>
    ({ ...vault, business: business.id }))).concat(shared, household?.vaults ?? []);
  return { vaults, family, groups: household?.groups ?? [] };
}

function resetGeneratedCode() {
  byId("new-code").value = "";
  byId("create").disabled = true;
}

function destinationNotice() {
  byId("family-ownership").hidden = !byId("shared-target").value;
}

function renderDestinations(family, groups) {
  resetGeneratedCode();
  const select = byId("shared-target");
  select.replaceChildren(new Option("Independent shared vault", ""));
  for (const group of groups) {
    select.add(new Option("Family · " + family + " · " + group, group));
  }
  select.dataset.family = groups.length ? family : "";
  byId("shared-destination").hidden = !groups.length;
  destinationNotice();
}

byId("shared-target").onchange = () => {
  resetGeneratedCode();
  destinationNotice();
};

let choices = [];
function updateUnlockControls() {
  const disabled = !byId("vault").value;
  byId("open").disabled = disabled;
  byId("unlock-code").disabled = disabled;
}
byId("vault").onchange = () => {
  byId("unlock-code").value = "";
  updateUnlockControls();
};

async function refreshVaults(active, preferred = byId("vault").value) {
  const { vaults, family, groups } = session.sharedGuest
    ? { vaults: await api(basePath), groups: [] } : await directoryChoices();
  if (!active()) return;
  renderDestinations(family, groups);
  choices = vaults;
  const picker = byId("vault");
  if (picker.value !== preferred) byId("unlock-code").value = "";
  picker.replaceChildren(...vaults.map(vault => new Option(vaultLabel(vault), vault.id)));
  if (preferred) picker.value = preferred;
  if (preferred && !picker.value) {
    byId("unlock-code").value = "";
    status("This vault is no longer available. Choose another vault.");
  }
  updateUnlockControls();
  if (!vaults.length) status("No shared vaults are assigned to this account.");
}

function renderRole(role) {
  view.role = role;
  const label = vaultLabel({ ...choices.find(entry => entry.id === view.id), id: view.id, role });
  byId("vault-title").textContent = label;
  const selectedOption = byId("vault").selectedOptions[0];
  if (selectedOption?.value === view.id) selectedOption.textContent = label;
  const family = Boolean(view.family);
  byId("family-roles").hidden = !family;
  for (const option of byId("member-role").options) {
    const disabled = family ? option.value === "guest" : option.value === "manager";
    option.hidden = disabled;
    option.disabled = disabled;
  }
  byId("rotation-needed").textContent = family
    ? "Writes are paused until a manager rotates this Family vault’s key."
    : "Writes are paused until the owner rotates this shared vault’s key.";
  byId("membership").hidden = !canManage(role);
  byId("incident-notice-choice").hidden = !canManage(role) || view.rotationRequired;
  if (!canManage(role)) {
    byId("member-form").reset();
    byId("members").replaceChildren();
  }
  byId("rotation-needed").hidden = !view.rotationRequired;
  byId("rotation").hidden = !canManage(role) || !view.rotationRequired;
  if (byId("rotation").hidden) resetRotation();
  byId("new-login").hidden = !canWrite(view);
  byId("edit").hidden = !canWrite(view);
  if (!canWrite(view)) closeEditor();
}

function lockAfterAccessLoss(id, error) {
  lockWithMessage("Shared vault locked because access could not be confirmed.");
  if (!(error instanceof RequestError) || error.code !== 403) return;
  choices = choices.filter(entry => entry.id !== id);
  const picker = byId("vault");
  picker.selectedOptions[0]?.remove();
  // Revoking this grant must not silently select another vault.
  picker.selectedIndex = -1;
  updateUnlockControls();
}

async function recheck(current, allowEpochChange = false) {
  // A background poll may return after a newer check for a save or reveal.
  const check = ++accessCheck;
  const generation = current.keyGeneration;
  const epoch = current.rotationEpoch;
  const stillCurrent = () => view === current && check === accessCheck &&
    current.keyGeneration === generation && current.rotationEpoch === epoch;
  let latest;
  try {
    latest = await api(vaultPath(current.id));
  } catch (error) {
    if (stillCurrent()) {
      if (error instanceof RequestError && error.code === 401) signedOut("Your session ended. Sign in again.");
      else lockAfterAccessLoss(current.id, error);
    }
    return false;
  }
  if (!stillCurrent() || !autoLock.check() || !checkConnection()) return false;
  if (current.keyGeneration !== latest.keyGeneration) {
    lockWithMessage("The shared vault key changed. Unlock with the replacement code.");
    return false;
  }
  const changed = current.audience?.version !== latest.audience?.version;
  const epochChanged = current.rotationEpoch !== latest.rotationEpoch;
  const reviewing = !byId("item-form").hidden;
  current.audience = latest.audience;
  current.rotationEpoch = latest.rotationEpoch;
  if (current.role !== latest.role || current.rotationRequired !== latest.rotationRequired) {
    current.rotationRequired = latest.rotationRequired;
    renderRole(latest.role);
  }
  if (reviewing && current.role === "viewer") {
    status("This vault is now read-only. Your unsaved changes were cleared.");
    byId("vault-title").focus();
    return false;
  }
  if (changed && reviewing) {
    closeEditor();
    status("Family access changed. Reopen the login to review who can read it before saving.");
    byId("vault-title").focus();
    return false;
  }
  if (epochChanged) {
    resetRotation();
    if (!allowEpochChange) {
      status("Membership changed. Prepare a new replacement key before rotating this vault.");
      return false;
    }
  }
  return true;
}

// A notice resume may check access at the same time as the owner opens its
// generic return. Review reads must not lose their result to the write-path
// access-check counter, but must still reject any changed vault authority.
async function reviewAccess(current) {
  if (view !== current || !autoLock.check() || !checkConnection()) return false;
  let latest;
  try { latest = await api(vaultPath(current.id)); }
  catch { return false; }
  return Boolean(latest && view === current && autoLock.check() && checkConnection() &&
    latest.keyGeneration === current.keyGeneration &&
    latest.rotationEpoch === current.rotationEpoch &&
    latest.audience?.version === current.audience?.version &&
    latest.role === current.role && !latest.rotationRequired);
}

function observeAccess() {
  if (view && checkConnection() && !busy) void recheck(view);
}

async function loadItems(current, active) {
  const rows = await api(vaultPath(current.id) + "/items");
  if (!active()) return;
  return Promise.all(rows.map(async row => ({
    ...row, summary: await openItemSummary(current.key, current.id, row.id, row),
  })));
}

function selectItem(item) {
  selected = item;
  closeEditor();
  redact();
  byId("detail").hidden = false;
  byId("item-title").textContent = item.summary.title;
  byId("username").textContent = item.summary.username;
  byId("website").textContent = item.summary.website;
  byId("item-title").focus();
}

function paintItems(items) {
  byId("incident-history").replaceChildren();
  selected = undefined;
  closeEditor();
  redact();
  byId("detail").hidden = true;
  byId("item-title").textContent = "";
  byId("username").textContent = "";
  byId("website").textContent = "";
  byId("items").replaceChildren(...items.map(item => {
    const row = document.createElement("li");
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = item.summary.title;
    button.onclick = () => {
      if (!busy && view && autoLock.check()) selectItem(item);
    };
    row.append(button);
    return row;
  }));
}

async function loadMembers(current, active) {
  const members = await api(vaultPath(current.id) + "/members");
  if (!active()) return;
  byId("members").replaceChildren(...members.map(({ subject, role }) => {
    const row = document.createElement("li");
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = "Remove " + subject;
    button.onclick = run(async comesBack => {
      if (!confirm("Remove this account's online access to this shared vault?")) return;
      await setMember(current, subject, null, comesBack);
    }, "Could not remove this member.");
    row.append(subject + " · " + role + " ", button);
    return row;
  }));
}

async function setMember(current, subject, role, active) {
  if (!await recheck(current) || !active() || !canManage(current.role)) return;
  await api(vaultPath(current.id) + "/members", "PUT", { subject, role });
  if (!active() || !await recheck(current, true)) return;
  byId("member-form").reset();
  await loadMembers(current, active);
  if (active()) status(role === null ? "Member access removed." : "Member role saved.");
}

const directory = createVaultPicker({
  api,
  onError(error) {
    if ([401, 403, 423].includes(error.code)) handleFailure(error, "Vault access changed.");
  },
  switchVault(id) {
    if (busy || !session || !autoLock.check()) return;
    lock();
    if (id?.startsWith("employee:")) {
      location.assign("/employee/#company=" + encodeURIComponent(id.slice(9)));
      return;
    }
    if (id === null) {
      location.assign("/");
      return;
    }
    byId("vault").replaceChildren();
    updateUnlockControls();
    void run(active => refreshVaults(active, id), "Could not refresh the vault list.")();
  },
});

byId("vaults-button").onclick = () => {
  if (!session || session.sharedGuest || busy || !autoLock.check()) return;
  byId("vaults-view").showModal();
  void directory.load(view?.id ?? byId("vault").value);
};

byId("refresh").onclick = run(async active => refreshVaults(active), "Could not refresh the vault list.");

function generateUnlockCode() {
  const material = crypto.getRandomValues(new Uint8Array(32));
  const code = btoa(String.fromCharCode(...material)).replaceAll("+", "-").replaceAll("/", "_").replace(/=$/, "");
  material.fill(0);
  return code;
}

byId("generate").onclick = () => {
  if (!session || session.sharedGuest || busy) return;
  byId("new-code").value = generateUnlockCode();
  byId("new-code").focus();
  byId("new-code").select();
  byId("create").disabled = false;
  autoLock.start();
};

byId("create-form").onsubmit = run(async active => {
  const code = byId("new-code").value;
  if (session.sharedGuest || !code) return;
  const target = byId("shared-target");
  const group = target.value;
  const family = target.dataset.family;
  const id = crypto.randomUUID();
  const { salt, wrapped } = await createKey(id, code);
  if (!active() || target.value !== group || code !== byId("new-code").value) return;
  if (group) {
    await api(householdPath + "/" + id, "PUT", { family, group, salt, wrapped });
  } else {
    await api(basePath + "/" + id, "PUT", { salt, wrapped });
  }
  if (!active()) return;
  await refreshVaults(active, id);
  if (!active()) return;
  byId("create-form").reset();
  byId("create").disabled = true;
  byId("creation").open = false;
  autoLock.stop({ keepAccessDeadline: Boolean(session) });
  byId("unlock-code").focus();
  status("Shared vault created. Enter its unlock code to open it.");
}, "Could not create the shared vault.");

byId("unlock-form").onsubmit = run(async active => {
  const id = byId("vault").value;
  const code = byId("unlock-code").value.trim();
  byId("unlock-code").value = "";
  if (!id || !code) return;
  const current = await api(vaultPath(id));
  if (!active()) return;
  try {
    current.key = await unlockKey(id, current.key, code);
  } catch {
    if (active()) status("Could not unlock the shared vault. Check its unlock code.");
    return;
  }
  if (!active()) return;
  const items = await loadItems(current, active);
  if (!active()) return;
  if (canManage(current.role)) await loadMembers(current, active);
  if (!active()) return;
  view = current;
  renderRole(current.role);
  paintItems(items);
  byId("locked").hidden = true;
  byId("unlocked").hidden = false;
  byId("lock").hidden = false;
  autoLock.start();
  accessTimer = setInterval(observeAccess, recheckMs);
  byId("vault-title").focus();
  const scope = { kind: current.family ? "family" : "shared", id: current.id };
  let resumeNoticeDelivery = false;
  try {
    const { policy: coverage } = await readSharedBreachCoverage(api, current, vaultPath(current.id));
    if (!active() || view !== current) return;
    const run = accountAuditBinding && readAccountHibpProgress(accountAuditBinding);
    if (run?.scheduledPolicyVersion && run.scopes.some(entry =>
      entry.kind === scope.kind && entry.id === scope.id)) {
      let head = null;
      try { head = await api(vaultPath(current.id) + "/breach-monitoring/head"); }
      catch { /* A scope whose head is unavailable remains pending. */ }
      let personalHead = null;
      try {
        const personal = run.scopes.find(entry => entry.kind === "personal");
        personalHead = await api("/v1/vault/" + encodeURIComponent(personal.id) +
          "/breach-monitoring/head");
      } catch { /* A changed or unavailable Personal policy cannot credit this scope. */ }
      if (!active() || view !== current) return;
      creditHistoricalScheduledHibpScope(accountAuditBinding, scope,
        coverage.auditInProgress ? null : coverage.lastAudit,
        head, personalHead);
    }
    byId("incident-audit-status").textContent = coverage.auditInProgress
      ? "The previous breach check was interrupted. External notices are paused. Run a full check of this vault while unlocked to resume them."
      : coverage.lastAudit
      ? `Historical audit ${coverage.lastAudit.complete ? "completed" : "incomplete"} at ${coverage.lastAudit.at}. ` +
        `${coverage.lastAudit.covered} eligible logins checked. Covered domains: ` +
        `${coverage.lastAudit.coveredDomains?.join(", ") || "none"}. ` +
        "Current scope status is unknown until you run a new check."
      : "No full audit recorded for this vault.";
    byId("incident-audit-status").textContent += accountHibpProgressMessage(
      accountAuditBinding && readAccountHibpProgress(accountAuditBinding));
    void showSharedNoticeChoice(current, coverage, active);
    resumeNoticeDelivery = coverage.externalAlerts;
  } catch {
    if (active() && view === current) byId("incident-audit-status").textContent =
      "Previous breach audit status unavailable. The vault remains open; retry the check when connected.";
  }
  const scheduled = accountAuditBinding &&
    pendingScheduledHibpScope(accountAuditBinding, scope);
  if (!scheduled && resumeNoticeDelivery && active() && view === current) {
    // Resume an uncertain receipt only while this vault is still open.
    void deliverCurrentSharedNotices(current, active);
  }
  if (scheduled) setTimeout(() => {
    if (view === current && !byId("unlocked").hidden && !document.hidden) {
      void run(next => auditSharedScope(next, scheduled),
        "Scheduled check stopped. Return to Personal, then retry this vault while unlocked.")();
    }
  }, 0);
}, "Could not open this shared vault.");

byId("refresh-items").onclick = run(async active => {
  if (!view) return;
  const current = view;
  if (!await recheck(current) || !active()) return;
  const items = await loadItems(current, active);
  if (active()) paintItems(items);
}, "Could not refresh shared logins.");

async function auditSharedScope(active, scheduled) {
  const current = view;
  if (!current || !canWrite(current)) {
    byId("incident-audit-status").textContent =
      "Open a writable vault with current access before checking its logins.";
    return;
  }
  const controller = new AbortController();
  incidentAuditController = controller;
  byId("incident-audit-status").textContent = scheduled
    ? "Continuing the scheduled check of this vault. No all-clear is available yet."
    : "Checking this vault. No all-clear is available yet.";
  try {
    if (scheduled) {
      const policy = await api("/v1/vault/" + encodeURIComponent(scheduled.personalId) +
        "/breach-monitoring/head");
      if (!active() || view !== current) return;
      if (!currentScheduledPersonalHead(policy, scheduled.version)) {
        byId("incident-audit-status").textContent =
          "Scheduled check stopped because Personal monitoring settings changed or its saved-login scope is stale. Return to Personal before retrying.";
        return;
      }
    }
    const result = await runManualSharedHibpAudit({ api, current, path: vaultPath(current.id),
      active: () => active() && view === current, recheck, signal: controller.signal,
      expectedMonitoringVersion: scheduled?.version });
    if (!active() || view !== current) return;
    if (!result) {
      byId("incident-audit-status").textContent =
        "The check stopped because access changed. Reopen this vault and retry.";
      return;
    }
    let message = scopedHibpAuditStatus(result, "vault");
    if (accountAuditBinding && readAccountHibpProgress(accountAuditBinding)) {
      const scope = { kind: current.family ? "family" : "shared", id: current.id };
      try {
        const path = vaultPath(current.id);
        const { version, policy: coverage } = await readSharedBreachCoverage(api, current, path);
        const head = await api(path + "/breach-monitoring/head");
        if (!active() || view !== current) return;
        const progress = recordAccountHibpScope(accountAuditBinding, scope,
          version === result.coverageVersion && head.version === version
            ? coverage.lastAudit : null, head);
        message += accountHibpProgressMessage(progress.run);
        if (progress.catalogChanged) message +=
          " The public catalog changed. Return to Personal and run a full audit, then recheck this vault and other pending scopes.";
      } catch {
        const progress = recordAccountHibpScope(accountAuditBinding, scope, null, null);
        message += accountHibpProgressMessage(progress.run);
      }
    }
    if (active() && view === current) {
      byId("incident-audit-status").textContent = message;
      const { policy } = await readSharedBreachCoverage(api, current, vaultPath(current.id));
      if (active() && view === current) {
        void showSharedNoticeChoice(current, policy, active);
        if (policy.externalAlerts) void deliverCurrentSharedNotices(current, active);
      }
    }
  } catch (error) {
    if (!active() || view !== current) return;
    if (scheduled && error instanceof RequestError && error.code === 409) {
      byId("incident-audit-status").textContent =
        "Scheduled check stopped because monitoring settings or this vault changed. Return to Personal, then retry while unlocked.";
      return;
    }
    if (error instanceof RequestError && [401, 403, 409, 423].includes(error.code)) throw error;
    if (error?.message === "Shared login access changed during audit") throw error;
    byId("incident-audit-status").textContent =
      "The breach check did not finish. No all-clear is available. Check your connection and retry.";
  } finally {
    if (incidentAuditController === controller) incidentAuditController = undefined;
  }
}

byId("audit-incidents").onclick = run(active => auditSharedScope(active),
  "Could not check this vault's saved logins.");

async function sharedNoticeTarget(active) {
  const android = Boolean(globalThis.openPassNotice);
  const id = android ? await androidIncidentTargetId({ active }) :
    await browserIncidentTargetId();
  return active() && id ? { id, channel: android ? "android" : "browser" } : null;
}

async function deliverCurrentSharedNotices(current, active) {
  if (noticeDeliveryRunning.has(current) || !active() || view !== current ||
      !canManage(current.role) || current.rotationRequired) return;
  noticeDeliveryRunning.add(current);
  try {
    const path = vaultPath(current.id);
    const target = await sharedNoticeTarget(active);
    if (!target || !active() || view !== current) return;
    const permission = target.channel === "android"
      ? await androidIncidentPermissionStatus({ active })
      : globalThis.Notification?.permission;
    if (permission !== "granted" || !active() || view !== current) return;
    const { version, policy } = await readSharedBreachCoverage(api, current, path);
    if (!active() || view !== current || !breachAlertAllowed(policy, target) ||
        policy.auditInProgress) return;
    const head = await api(path + "/breach-monitoring/head");
    if (!active() || view !== current || !head?.current || head.version !== version) return;
    const rows = await api(path + "/items");
    if (!active() || view !== current || !Array.isArray(rows)) return;
    for (const row of rows) {
      if (!active() || view !== current) return;
      const outcome = await deliverSharedIncidentNotice({ api, current, path,
        itemId: row.id, target, active: () => active() && view === current, recheck });
      if (!outcome || !["current", "delivered"].includes(outcome.state)) return;
    }
  } catch {
    if (active() && view === current) byId("incident-notice-status").textContent =
      "Device notice delivery could not be confirmed. Check this vault and retry its full check.";
  } finally {
    noticeDeliveryRunning.delete(current);
  }
}

async function showSharedNoticeChoice(current, policy, active) {
  const panel = byId("incident-notice-choice");
  panel.hidden = !canManage(current.role) || current.rotationRequired;
  if (panel.hidden || !active() || view !== current) return;
  const enable = byId("incident-notice-on");
  const disable = byId("incident-notice-off");
  enable.hidden = false;
  enable.disabled = true;
  disable.hidden = true;
  const output = byId("incident-notice-status");
  output.textContent = "Checking this device's notice choice…";
  try {
    const target = await sharedNoticeTarget(active);
    if (!active() || view !== current) return;
    if (!target) {
      output.textContent = "Device notices are unavailable here. Protected history remains available.";
      return;
    }
    const allowed = breachAlertAllowed(policy, target);
    const head = await api(vaultPath(current.id) + "/breach-monitoring/head");
    if (!active() || view !== current) return;
    enable.disabled = false;
    enable.hidden = allowed;
    disable.hidden = !allowed;
    output.textContent = allowed
      ? head.current && !policy.auditInProgress
        ? "Notices are selected for this device and this vault has a current full check."
        : "Notices are selected for this device. Run a full check of this vault before delivery."
      : "Device notices are off for this vault.";
  } catch {
    if (active() && view === current) {
      output.textContent = "Could not check this device's notice choice. Reopen the vault and retry.";
    }
  }
}

byId("incident-notice-on").onclick = run(async active => {
  const current = view;
  if (!current || !canManage(current.role)) return;
  // Begin the OS permission prompt in the click's user activation.
  const android = Boolean(globalThis.openPassNotice);
  const permission = android ? requestAndroidIncidentPermission({ active }) :
    requestBrowserIncidentPermission();
  const granted = await permission;
  if (!active() || view !== current) return;
  const output = byId("incident-notice-status");
  if (granted !== "granted") {
    output.textContent = "Notification permission was not granted. Device notices remain off.";
    return;
  }
  const target = await sharedNoticeTarget(active);
  if (!active() || view !== current) return;
  if (!target) {
    output.textContent = "Could not identify this device. Device notices remain off.";
    return;
  }
  if (!android) {
    try {
      if (!await installBrowserIncidentWorker()) {
        output.textContent = "Could not prepare browser notifications. Device notices remain off.";
        return;
      }
    } catch {
      if (active() && view === current) output.textContent =
        "Could not prepare browser notifications. Device notices remain off.";
      return;
    }
  }
  if (!active() || view !== current) return;
  const saved = await saveSharedIncidentNoticeChoice({ api, current,
    path: vaultPath(current.id), active: () => active() && view === current,
    recheck, target, allowed: true });
  if (saved && active() && view === current) await showSharedNoticeChoice(current, saved.policy, active);
}, "Could not save this device's notice choice. Check the connection and try again.");

byId("incident-notice-off").onclick = run(async active => {
  const current = view;
  if (!current || !canManage(current.role)) return;
  const target = await sharedNoticeTarget(active);
  if (!active() || view !== current || !target) return;
  const saved = await saveSharedIncidentNoticeChoice({ api, current,
    path: vaultPath(current.id), active: () => active() && view === current,
    recheck, target, allowed: false });
  if (saved && active() && view === current) await showSharedNoticeChoice(current, saved.policy, active);
}, "Could not turn off this device's notices. Reopen the vault and try again.");

async function loadSharedIncidentHistory(active, finalGate) {
  const current = view;
  const access = finalGate ? reviewAccess : recheck;
  if (!current || !await access(current) || !active()) return;
  byId("incident-history").replaceChildren();
  let history = await readSharedIncidentHistory(api, current.key, current.id, vaultPath(current.id),
    () => active() && view === current);
  if (!active() || view !== current || !history || !await access(current)) return;
  if (finalGate && !await finalGate()) return false;
  if (!active() || view !== current) return false;
  const render = () => paintScopedIncidentHistory(byId("incident-history"), history,
    (entry, target, button) => void run(async timelineActive => {
      if (!await recheck(current) || !timelineActive() || view !== current) return;
      const timeline = await readSharedIncidentTimeline(api, current.key, current.id, vaultPath(current.id),
        entry, () => timelineActive() && view === current && target.isConnected);
      if (timelineActive() && view === current && target.isConnected && timeline &&
          await recheck(current) && timelineActive() && target.isConnected) {
        paintScopedIncidentTimeline(target, timeline);
        button.disabled = true;
      }
    }, "Could not load protected source updates. Check your access and try again.")(),
    canWrite(current) ? (entry, decision) => void run(async decisionActive => {
      if (!await recheck(current) || !decisionActive() || view !== current) return;
      const updated = await decideSharedIncidentInbox(api, current, vaultPath(current.id),
        entry, decision, () => decisionActive() && view === current);
      if (!decisionActive() || view !== current || !updated) return;
      history = history.map(row => row.id === updated.id ? updated : row);
      render();
      status("Incident decision saved in this vault.");
    }, "Could not save this incident decision. Refresh and check your access.")() : null);
  render();
  return true;
}

byId("load-incidents").onclick = run(loadSharedIncidentHistory,
  "Could not load incident history. Check your access and try again.");

byId("security-review-dismiss").onclick = () => {
  clearIncidentReviewHint();
  byId("security-review-return").hidden = true;
};

byId("security-review-vault").onclick = run(async active => {
  if (byId("security-review-return").hidden) return;
  if (!incidentReviewHintPending()) {
    byId("security-review-return").hidden = true;
    status("This security notice expired. Run a fresh incident check in this vault.");
    return;
  }
  const current = view;
  if (!current || byId("unlocked").hidden) {
    status("Choose and unlock a vault, then review its security notice.");
    return;
  }
  const unavailable = "This vault notice could not be opened. Check current access and run a fresh incident check.";
  try {
    const target = await sharedNoticeTarget(active);
    if (!target || !active() || view !== current) return;
    const permissionStatus = () => target.channel === "android" ?
      androidIncidentPermissionStatus({ active }) : globalThis.Notification?.permission;
    const review = () => canOpenSharedIncidentReview({ api, current,
      path: vaultPath(current.id), target, permissionStatus,
      active: () => active() && view === current, recheck: reviewAccess });
    const allowed = await review();
    if (!active() || view !== current) return;
    clearIncidentReviewHint();
    byId("security-review-return").hidden = true;
    if (!allowed) { status(unavailable); return; }
    const opened = await loadSharedIncidentHistory(active, review);
    if (opened && active() && view === current) {
      byId("incidents").open = true;
      status("Vault incident history opened after checking current access.");
    } else if (active() && view === current) status(unavailable);
  } catch (error) {
    if (!active() || view !== current) return;
    if (error instanceof RequestError && [401, 403, 423].includes(error.code)) throw error;
    clearIncidentReviewHint();
    byId("security-review-return").hidden = true;
    status(unavailable);
  }
}, "Could not check the security notice. Reopen the vault and try again.");

byId("reveal").onclick = run(async active => {
  if (!byId("secret").hidden) return redact();
  const current = view;
  const item = selected;
  if (!current || !item || !await recheck(current) || !active()) return;
  const { password } = await openItemSecret(current.key, current.id, item.id, item, "login");
  if (!active()) return;
  byId("revealed").textContent = password;
  byId("secret").hidden = false;
  byId("reveal").setAttribute("aria-expanded", "true");
  byId("reveal").textContent = "Hide password";
}, "Could not reveal this password.");

function openEditor(item) {
  if (!view || busy || !canWrite(view) || !autoLock.check()) return;
  redact();
  closeEditor();
  byId("detail").hidden = true;
  editing = item;
  if (view.family) {
    const count = view.audience.count;
    const others = count - 1;
    const audience = others === 0 ? "Only you have access."
      : "You and " + others + (others === 1 ? " other member" : " other members") + " can read this login.";
    const notice = byId("login-audience");
    notice.textContent = "Family " + view.family + " owns this login in " + view.group + ". " + audience +
      " To change vaults, cancel this draft and choose Vaults.";
    notice.hidden = false;
    byId("title").setAttribute("aria-describedby", "login-audience");
  }
  byId("title").value = item?.summary.title ?? "";
  byId("input-username").value = item?.summary.username ?? "";
  byId("input-website").value = item?.summary.website ?? "";
  byId("password").required = !item;
  byId("password").placeholder = item ? "Leave blank to keep current password" : "";
  byId("item-form").hidden = false;
  byId("title").focus();
}

byId("new-login").onclick = () => openEditor();
byId("edit").onclick = () => openEditor(selected);
byId("cancel").onclick = () => {
  if (busy) return;
  closeEditor();
  if (selected) selectItem(selected);
  else byId("new-login").focus();
};

byId("item-form").onsubmit = run(async active => {
  const current = view;
  const item = editing;
  const audienceVersion = current?.audience?.version;
  if (!current || !await recheck(current) || !active() || !canWrite(current) || byId("item-form").hidden) return;
  const title = byId("title").value.trim();
  if (!title) return status("Enter a title for the shared login.");
  const id = item?.id ?? crypto.randomUUID();
  const expectedVersion = item?.version ?? 0;
  const replacement = byId("password").value;
  const secret = replacement ? { password: replacement } : item
    ? await openItemSecret(current.key, current.id, id, item, "login") : null;
  if (!active() || !secret) return;
  const summary = { type: "login", title, username: byId("input-username").value.trim(), website: byId("input-website").value.trim() };
  const envelope = await sealItem(current.key, current.id, id, expectedVersion + 1, { summary, secret });
  if (!active()) return;
  await api(vaultPath(current.id) + "/items/" + id, "PUT", {
    expectedVersion, keyGeneration: current.keyGeneration, envelope, audienceVersion,
  });
  if (!active()) return;
  const items = await loadItems(current, active);
  if (active()) {
    paintItems(items);
    status("Shared login saved.");
  }
}, "Could not save the shared login.");

byId("generate-replacement").onclick = () => {
  if (busy || !canManage(view?.role) || !view.rotationRequired || !autoLock.check()) return;
  const code = byId("replacement-code");
  generatedReplacementCode = generateUnlockCode();
  code.value = generatedReplacementCode;
  byId("replacement-saved").checked = false;
  byId("rotate").disabled = true;
  code.focus();
  code.select();
};

function updateRotateButton() {
  byId("rotate").disabled = !byId("replacement-saved").checked || !byId("replacement-code").value;
}
byId("replacement-saved").onchange = updateRotateButton;
byId("replacement-code").oninput = updateRotateButton;

byId("rotation-form").onsubmit = run(async active => {
  const current = view;
  const code = byId("replacement-code").value.trim();
  if (!current || !code || !byId("replacement-saved").checked || !await recheck(current) ||
      !active() || !canManage(current.role) || !current.rotationRequired) return;
  let result;
  try {
    result = await rotateSharedIncidentVault(api, current, vaultPath(current.id), code,
      generatedReplacementCode, () => loadItems(current, active), active);
  } catch (error) {
    if (active() && error instanceof TypeError && [
      "Generate and save a new replacement code",
      "Use the saved replacement code from the interrupted rotation",
    ].includes(error.message)) return status(error.message + ".");
    throw error;
  }
  if (!active() || !result) return;
  current.key = result.key;
  current.keyGeneration = result.keyGeneration;
  current.rotationRequired = false;
  renderRole(current.role);
  paintItems(result.items);
  byId("vault-title").focus();
  status("Shared vault key rotated. Share the saved replacement code with current members.");
}, "Could not confirm key rotation. Refresh to check whether the vault now requires the replacement code.");

byId("member-form").onsubmit = run(async active => {
  if (!view) return;
  const subject = byId("member-subject").value.trim();
  if (!subject) return status("Enter the configured account subject.");
  await setMember(view, subject, byId("member-role").value, active);
}, "Could not update this member.");

byId("lock").onclick = () => lockWithMessage("Shared vault locked.");
const openSession = installSignOut({
  channel: accessChanges,
  request: () => api("/v1/sign-out", "POST"),
  clear: () => signedOut(""),
  sessionProof: () => session?.csrf,
});
window.addEventListener("offline", () => {
  if (view || (busy && session)) lockWithMessage(disconnected);
});
function guardInteraction(event) {
  if (view && !checkConnection()) {
    event.preventDefault();
    event.stopImmediatePropagation();
  }
}
for (const type of ["click", "keydown", "input", "submit"]) {
  byId("unlocked").addEventListener(type, guardInteraction, { capture: true });
}
window.addEventListener("pagehide", lock);
const destination = new URLSearchParams(location.hash.slice(1)).get("vault");
if (destination !== null) history.replaceState(null, "", location.pathname);
await openSession(() => api("/v1/session"), async (active, initial) => {
  if (!active()) return;
  session = initial;
  accountAuditBinding = await accountAuditSessionBinding(initial).catch(() => undefined);
  if (!active()) return;
  byId("personal").hidden = Boolean(session.sharedGuest);
  byId("vaults-button").hidden = Boolean(session.sharedGuest);
  byId("creation").hidden = Boolean(session.sharedGuest);
  byId("sign-out").hidden = false;
  lock();
  byId("security-review-return").hidden = !incidentReviewHintPending();
  if (autoLock.setAccessDeadline(session.expires)) await refreshVaults(() => Boolean(session), destination);
}, error => {
  if (error instanceof RequestError && error.code === 401) signedOut("");
  else if (session) handleFailure(error, "Could not load shared vaults.");
  else signedOut("Could not check the current session.");
});
