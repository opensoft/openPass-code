import { deviceControls } from "./device-controls.mjs";
import { clearPersonalUnlock, preparePersonalUnlock } from "./device-crypto.mjs";
import { createKey, unlockKey, sealItem, openItemSummary, openItemSecret,
  AttachmentError, attachmentFileLimit, openAttachment, sealAttachment, openCollections, sealCollections,
  enrollVaultRotation, prepareVaultRotation, prepareRecoveryKit, prepareRecoveryKitRetirement,
  prepareVaultRecovery, recoveryKitId, sealSavedKitActivation, openSavedKitActivation, createIPhoneAutoFillCopy,
  createAndroidAutoFillCopy, isAndroidAutoFillTarget } from "./crypto.mjs";
import { availableTags, filterEntries, OrganizationError, tagsFromInput } from "./organization.mjs";
import { itemTypes } from "./item-types.mjs";
import { createItemControl, downloadFile } from "./item-controls.mjs";
import { createTotp, TotpSetupError } from "./totp.mjs";

import { vaultOrigin as extensionDemoOrigin } from "./extension-binding.mjs";
import { captureCheckout, checkoutRequest, clearCheckout, matchesLoginOrigin, sendCheckout } from "./checkout-client.mjs";
import { generatePassword, maximumGeneratedLength, minimumGeneratedLength } from "./password-generator.mjs";


import { purgeTravelCopy, suspendOfflineUnlock, travelPolicyFromDenial } from "./offline-cache.mjs";
import { createVaultAutoLock } from "./vault-lock.mjs";
import { installSignOut } from "./vault-sign-out.mjs";
import { createRecoveryControls, hasRecoveryKit } from "./managed-recovery.mjs";
import { createTravelControls } from "./travel-controls.mjs";
import { healthMessages, inspectCredentialHealth, readSiteCatalog } from "./credential-health.mjs";
import { createWalletPasskeyControls } from "./wallet-passkey-controls.mjs";
import { createItemLinkControls } from "./item-link-controls.mjs";
import { createVaultPicker } from "./vault-picker.mjs";
import { createMigrationControls } from "./migration-controls.mjs";
import { readOwnerIncidentHistory, readOwnerIncidentTimeline, decideOwnerGuidedPasswordChange,
  decideOwnerIncidentAction, decideOwnerIncidentInbox } from "./incident-history-client.mjs";
import { hasUnqueuedExternalAlerts } from "./incident-response.mjs";
import { runManualHibpAudit } from "./hibp-audit-client.mjs";
import { inventoryHibpAuditScopes } from "./hibp-audit.mjs";
import { accountAuditSessionBinding, accountHibpProgressMessage,
  advanceAccountHibpScheduledPolicy, checkAccountHibpProgress, clearAccountHibpProgress,
  readAccountHibpProgress, recordAccountHibpScope, recoverScheduledAccountHibpProgress,
  startAccountHibpProgress } from "./account-hibp-progress.mjs";
import { breachCatalogRefreshDue, checkBreachMonitoring, describeBreachCoverage, fullBreachAuditDue,
  breachAlertAllowed, describeBreachAuditFailure, recordBreachAudit, setBreachAlertTarget,
  setBreachMonitoringChoice } from "./breach-monitoring.mjs";
import { readOwnerBreachMonitoring, readOwnerBreachMonitoringHead,
  saveOwnerBreachMonitoring } from "./breach-monitoring-client.mjs";
import { runOptedInBreachCycle } from "./breach-monitoring-cycle.mjs";
import { deliverOwnerIncidentNotice } from "./incident-delivery.mjs";
import { currentHibpSnapshot, readHibpSnapshot } from "./hibp-catalog.mjs";
import { androidIncidentTargetId, browserIncidentTargetId, installBrowserIncidentWorker,
  androidIncidentPermissionStatus, requestAndroidIncidentPermission,
  requestBrowserIncidentPermission } from "./incident-notifications.mjs";
import { captureIncidentReviewHint, incidentReviewHintPending, clearIncidentReviewHint,
  canOpenIncidentReview } from "./incident-review-route.mjs";

const byId = id => document.getElementById(id);
const status = message => { byId("status").textContent = message; };
captureIncidentReviewHint();

let csrf;
let accountAuditBinding;
let deviceAccess = false;
const devices = deviceControls({ api, run, status, currentVault: () => vault, currentKey: () => key,
  unlocked: showUnlocked, lock: lockWithMessage, signedOut: sessionEnded, travelDenied });
let vault;
let key;
let entries = [];
let incidentRows = [];
let incidentAuditController;
let incidentMonitoringController;
let incidentMonitoringTask;
let incidentMonitoringTimer;
let incidentMonitoringStart;
let incidentNoticePolicy;
let incidentNoticeRender = 0;
let collections = [];
let collectionsVersion = 0;
let selected;
let editing;
let epoch = 0;
let busy = false;
let sessionExpires;
const autoFillAllowed = { iphone: false, android: false };
let extensionUnlock;
let stopTotp;
let checkout;
let pendingKit;
let kitExpiryTimer;
let kitUpdateUnconfirmed = false;
let replacingKit = false;
const savedKitActivationKey = "openpass-saved-kit-activation";
const savedKitActivationMs = 10 * 60_000;
let travel;
let sessionReady = false;
let travelClosed = false;
let travelPoll;
let travelRead = 0;
const autoLock = createVaultAutoLock(reason => {
  if (reason === "expired") {
    sessionEnded();
  } else if (reason === "background") {
    if (csrf) lockWithMessage("Vault locked in the background.", { restoreFocus: false });
  } else {
    lockWithMessage("Vault locked after inactivity.", { keepVerification: true });
  }
}, () => {
  if (busy) return false;
  if (key) return !editing && !byId("item-form").hidden;
  const recovery = byId("passphrase-help");
  return Boolean(csrf && recovery.open && !recovery.hidden);
});
const recoveryControls = createRecoveryControls({ api, run, status, currentVault: () => vault });
const travelControls = createTravelControls({ api, run, status, apply: acceptTravelChange });
const itemLinkControls = createItemLinkControls({ api, run, status, current: () => selected,
  readSecret: entry => openItemSecret(key, vault.id, entry.id, entry, "login") });
const walletPasskeyControls = createWalletPasskeyControls({ api, run, current: () => selected, vaultId: () => vault.id,
  itemKey: () => key });
const migrationControls = createMigrationControls({ api, run, status, currentVault: () => vault,
  currentKey: () => key, refresh: reload, download: downloadFile });

for (const [value, { label }] of Object.entries(itemTypes)) {
  byId("item-type").add(new Option(label, value));
}

class RequestError extends Error {
  constructor(statusCode, travelPolicy) {
    super("Vault request failed");
    this.statusCode = statusCode;
    this.travelPolicy = travelPolicy;
  }
}


const vaultChanges = typeof BroadcastChannel === "function" ? new BroadcastChannel("openpass-offline-vault") : null;

async function disableOfflineUnlock() {
  vaultChanges?.postMessage("lock");
  await suspendOfflineUnlock();
}

async function api(path, { method = "GET", payload, timeoutMs = 15_000 } = {}) {
  const headers = {};
  if (csrf) headers["x-csrf-token"] = csrf;
  if (payload !== undefined) headers["Content-Type"] = "application/json";
  const response = await fetch(path, { method, headers, redirect: "error", keepalive: path === "/v1/sign-out", cache: "no-store", signal: AbortSignal.timeout(timeoutMs),
    body: payload === undefined ? undefined : JSON.stringify(payload) });

  if (response.status === 401 || (response.status === 403 && ["/v1/session", "/v1/vault"].includes(path))) {
    await disableOfflineUnlock().catch(() => {});
  }
  if (!response.ok) throw new RequestError(response.status, travelPolicyFromDenial(response));
  return response.json();
}

function setRevealButton(expanded) {
  const noun = itemTypes[selected?.summary?.type]?.revealLabel;
  const button = byId("show");
  button.textContent = expanded
    ? (noun ? "Hide " + noun : "Hide protected fields")
    : (noun ? "Show " + noun : "Reveal protected fields");
  button.setAttribute("aria-expanded", String(expanded));
}

function hideProtected() {
  stopTotp?.();
  stopTotp = undefined;
  const fields = byId("protected-fields");
  fields.replaceChildren();
  fields.hidden = true;
  setRevealButton(false);
}

function concealDetail() {
  byId("iphone-autofill-form").reset();
  byId("iphone-autofill").open = false;
  byId("iphone-autofill").hidden = true;
  byId("android-autofill-form").reset();
  byId("android-autofill").open = false;
  byId("android-autofill").hidden = true;
  itemLinkControls.reset();
  walletPasskeyControls.reset();
  hideProtected();
  for (const id of ["item-title", "item-status"]) byId(id).textContent = "";
  byId("metadata").replaceChildren();
  byId("history").replaceChildren();
  byId("history").hidden = true;
  byId("history-button").setAttribute("aria-expanded", "false");
  byId("detail").hidden = true;
}

function clearEditor() {
  byId("item-form").reset();
  configureGenerator();
  byId("visible-editor").replaceChildren();
  byId("protected-editor").replaceChildren();
  byId("load-edit-fields").hidden = true;
  byId("item-form").hidden = true;
  editing = undefined;
}

const accountButton = byId("account-button");
const accountPanel = byId("account-panel");

function showAccount(open) {
  accountPanel.hidden = !open;
  accountButton.setAttribute("aria-expanded", String(open));
}

accountButton.onclick = () => showAccount(accountPanel.hidden);
document.addEventListener("click", event => {
  if (!accountPanel.hidden && !accountButton.contains(event.target)) showAccount(false);
});
document.addEventListener("focusin", event => {
  if (!accountPanel.hidden && !byId("account").contains(event.target)) showAccount(false);
});
document.addEventListener("keydown", event => {
  if (event.key === "Escape" && !accountPanel.hidden) {
    showAccount(false);
    accountButton.focus();
  }
});

// Current Android clients can verify the account before selecting a vault.
// Only an explicitly paired QA page enables the inert directory examples.
const samples = Boolean(document.querySelector(".vault-build[data-sample-vaults]"));
const directoryFirst = Boolean(globalThis.openPassAccount) || samples;
if (directoryFirst) {
  byId("locked").after(byId("travel-settings"));
  byId("vault-navigation").classList.add("directory-first");
}
const directoryOptions = {
  api,
  onError(error) {
    if (error.statusCode === 401) sessionEnded();
    if (error.statusCode === 423) void travelDenied(error);
  },
  switchVault(id) {
    if (busy || !csrf || !autoLock.check()) return;
    if (id === null) return selectPersonal();
    lock({ leaving: true });
    if (id.startsWith("employee:")) location.assign("/employee/#company=" + encodeURIComponent(id.slice(9)));
    else location.assign("/shared/#vault=" + encodeURIComponent(id));
  },
};
const picker = createVaultPicker(directoryOptions);
const home = createVaultPicker({ ...directoryOptions, home: true, grouped: directoryFirst, samples });

function refreshHome() {
  if (!byId("home-memberships").hidden && !document.hidden && autoLock.check()) {
    void home.load(null, Boolean(vault));
  }
}
byId("retry-directory").onclick = refreshHome;

function canChooseVault() {
  return csrf && vault !== undefined && !travelClosed && !busy && autoLock.check();
}

function openAddVault() {
  if (!canChooseVault()) return;
  byId("add-personal").hidden = vault !== null;
  byId("personal-added").hidden = vault === null;
  byId("add-vault-view").showModal();
}

function startPersonalSetup() {
  if (!canChooseVault() || vault !== null) return;
  byId("add-vault-view").close();
  byId("vaults-view").close();
  byId("empty-personal").hidden = true;
  byId("personal-entry").hidden = false;
  byId("passphrase").focus();
}

byId("home-add").onclick = byId("picker-add").onclick = openAddVault;
byId("create-personal").onclick = byId("add-personal").onclick = startPersonalSetup;
byId("cancel-setup").onclick = () => {
  if (vault !== null || busy) return;
  byId("unlock-form").reset();
  clearUnlockFeedback();
  status("");
  byId("personal-entry").hidden = true;
  byId("empty-personal").hidden = false;
  byId("create-personal").focus();
};

function openAccountView(view) {
  if (!csrf) return;
  // Native dialogs restore focus to their opener. The menu item disappears.
  if (!accountPanel.hidden) accountButton.focus();
  showAccount(false);
  if (view === "profile-view") {
    byId("profile-devices").hidden = !key || byId("device-settings").hidden;
    byId("profile-password").hidden = !key || byId("vault-key-settings").hidden;
  }
  byId(view).showModal();
  if (view === "profile-view") void devices.refreshAccount?.();
  if (view === "vaults-view") {
    byId("picker-add").hidden = travelClosed || vault === undefined;
    void picker.load(directoryFirst && !key ? undefined : null, Boolean(vault), Boolean(key));
  }
}

function openVaultSettings(id) {
  byId("profile-view").close();
  const section = byId(id);
  if (!key || !autoLock.check() || section.hidden) return;
  section.open = true;
  section.querySelector("summary").focus();
  section.scrollIntoView({ block: "start" });
}

byId("vaults-button").onclick = () => openAccountView("vaults-view");
function selectPersonal() {
  if (!vault || key || !canChooseVault()) return;
  if (directoryFirst) {
    home.clear();
    byId("home-heading").hidden = true;
    byId("home-memberships").hidden = true;
    byId("back-to-vaults").hidden = false;
    byId("personal-entry").hidden = false;
    byId("locked").hidden = false;
    byId("unlock-heading").focus();
    byId("back-to-vaults").scrollIntoView({ block: "nearest" });
  } else {
    byId("unlock-current").click();
  }
}

byId("choose-vault").onclick = () => {
  if (key) openAccountView("vaults-view");
  else selectPersonal();
};
byId("back-to-vaults").onclick = () => {
  if (!key && canChooseVault()) lockWithMessage("", { keepVerification: true });
};
byId("profile-button").onclick = () => openAccountView("profile-view");
byId("profile-devices").onclick = () => openVaultSettings("device-settings");
byId("profile-password").onclick = () => openVaultSettings("vault-key-settings");

function showCurrentVault(unlocked) {
  const available = Boolean(csrf) && vault !== undefined && !travelClosed;
  const onHome = available && !unlocked;
  home.clear();
  byId("vault-navigation").hidden = !available;
  byId("home-heading").hidden = !onHome;
  byId("home-memberships").hidden = !onHome;
  byId("current-vault").hidden = !available || !vault;
  byId("choose-vault").setAttribute("aria-label", unlocked ? "Personal, choose vault" :
    directoryFirst ? "Personal, show unlock options" : "Unlock Personal");
  byId("choose-vault").setAttribute("aria-haspopup", unlocked ? "dialog" : "false");
  byId("empty-personal").hidden = !onHome || vault !== null;
  byId("back-to-vaults").hidden = true;
  byId("personal-entry").hidden = !onHome || !vault || directoryFirst;
  byId("cancel-setup").hidden = vault !== null;
  byId("current-state").textContent = unlocked ? "Unlocked" : "Locked";
  byId("unlock-current").hidden = unlocked;
  byId("lock").hidden = !unlocked;
  byId("security-review-personal").disabled = !unlocked;
}

byId("unlock-current").onclick = () => {
  if (!csrf || !vault || travelClosed || busy || key || !autoLock.check()) return;
  if (directoryFirst && byId("personal-entry").hidden) selectPersonal();
  const device = byId("device-unlock");
  if (!byId("device-options").hidden && !device.hidden) {
    device.click();
  } else {
    byId("passphrase").focus();
  }
};

function lock({ deviceFailure, keepVerification = false, leaving = false } = {}) {
  incidentAuditController?.abort();
  incidentAuditController = undefined;
  incidentMonitoringController?.abort();
  incidentMonitoringController = undefined;
  clearInterval(incidentMonitoringTimer);
  clearTimeout(incidentMonitoringStart);
  incidentMonitoringTimer = undefined;
  incidentMonitoringStart = undefined;
  showAccount(false);
  byId("security-review-return").hidden = true;
  byId("add-vault-view").close();
  picker.clear();
  byId("vaults-view").close();
  byId("profile-view").close();
  clearTimeout(searchAnnouncementTimer);
  byId("search-announcement").textContent = "";
  autoLock.stop({ keepAccessDeadline: Boolean(csrf) });
  epoch++;
  clearPersonalUnlock(key);
  key = undefined;
  devices.configure(deviceAccess && Boolean(csrf) && !travelClosed, deviceFailure, keepVerification);
  extensionUnlock = undefined;
  entries = [];
  incidentRows = [];
  byId("incident-history-panel").open = false;
  byId("incident-history-status").textContent = "";
  byId("incident-audit-status").textContent = "";
  byId("incident-coverage-status").textContent = "";
  byId("incident-account-status").textContent = "";
  byId("incident-monitoring-status").textContent = "";
  byId("incident-monitoring-form").reset();
  incidentNoticePolicy = undefined;
  incidentNoticeRender++;
  byId("incident-notice-choice").hidden = true;
  byId("incident-notice-status").textContent = "";
  byId("incident-history-list").replaceChildren();
  selected = undefined;
  byId("items").replaceChildren();
  clearHealthReport();
  migrationControls.reset();
  byId("health-form").reset();
  byId("credential-health").open = false;
  clearEditor();
  byId("unlock-form").reset();
  clearUnlockFeedback();
  byId("passphrase-help").open = false;
  byId("vault-key-settings").open = false;
  byId("rotation-form").reset();
  byId("kit-settings").open = false;
  byId("kit-active-id").textContent = "";
  byId("kit-active-id").hidden = true;
  replacingKit = false;
  byId("kit-form").reset();
  byId("recovery-form").reset();
  clearPendingKit();
  collections = [];
  collectionsVersion = 0;
  byId("collection-controls").open = false;
  renderCollections();
  applyFilters({ query: "", tag: "", mode: "items" });
  concealDetail();
  byId("unlocked").hidden = true;
  showCurrentVault(false);
  byId("locked").hidden = byId("vault-navigation").hidden || (directoryFirst && Boolean(vault));
  if (!leaving && sessionReady) {
    refreshHome();
    showIncidentReturnHint();
  }
  byId("travel-blocked").hidden = !csrf || !travelClosed;
  byId("session-actions").hidden = !csrf;
  byId("sign-in").hidden = Boolean(csrf);
  announceExtensionState();
}

function signedOut({ preserveCheckout = false } = {}) {
  clearAccountHibpProgress();
  accountAuditBinding = undefined;
  kitUpdateUnconfirmed = false;
  discardPendingKit();
  clearInterval(travelPoll);
  travelRead++;
  travel = undefined;
  sessionReady = false;
  travelClosed = false;
  travelControls.render(undefined);
  csrf = undefined;
  deviceAccess = false;
  byId("vault-account").textContent = "";
  byId("profile-name").textContent = "";
  byId("account-name").textContent = "";
  sessionExpires = undefined;
  vault = undefined;
  recoveryControls.clear();
  checkout = undefined;
  if (!preserveCheckout) clearCheckout();
  lock();
  renderCheckout();
}

function sessionEnded(restoreFocus = true) {
  signedOut();
  if (restoreFocus) byId("sign-in-link").focus();
  status("Your session ended. Sign in again to unlock your vault.");
}

function configureUnlock() {
  byId("unlock-heading").textContent = vault
    ? (directoryFirst ? "Unlock Personal" : "Unlock your vault") : "Create your personal vault";
  const help = directoryFirst ? "Your vault passphrase is separate from sign-in."
    : "This account already has an encrypted vault. Sign-in confirms your account. Unlock separately to read your items. To switch accounts, sign out first.";
  byId("unlock-help").textContent = vault
    ? help
    : "Your vault passphrase is separate from sign-in. Choose a long, unique passphrase of at least 16 characters. Save it somewhere safe. Set up an emergency kit after you unlock.";
  byId("unlock").textContent = vault ? "Unlock" : "Create vault";
  byId("confirmation-label").hidden = Boolean(vault);
  byId("passphrase-help").hidden = !vault;
  recoveryControls.renderOwner(vault);
  byId("no-recovery-kit").hidden = hasRecoveryKit(vault);
}


const unlockFields = ["passphrase", "confirmation", "kit-passphrase", "recovery-code"];
let unlockFeedbackField;

function clearUnlockFeedback() {
  for (const id of unlockFields) byId(id).removeAttribute("aria-invalid");
  if (!unlockFeedbackField) return;
  const { field, description } = unlockFeedbackField;
  if (description === null) field.removeAttribute("aria-describedby");
  else field.setAttribute("aria-describedby", description);
  unlockFeedbackField = undefined;
}

function focusUnlockFeedback(field) {
  const description = field.getAttribute("aria-describedby");
  unlockFeedbackField = { field, description };
  field.setAttribute("aria-describedby", description ? description + " status" : "status");
  field.focus();
}

function showUnlockError(id, message) {
  clearUnlockFeedback();
  const field = byId(id);
  field.setAttribute("aria-invalid", "true");
  status(message);
  focusUnlockFeedback(field);
}

for (const id of unlockFields) byId(id).addEventListener("input", clearUnlockFeedback);

function addPassphraseToggle(field) {
  const button = byId("passphrase-toggle").content.firstElementChild.cloneNode(true);
  const label = field.labels[0].textContent.toLowerCase();
  field.spellcheck = false;
  field.autocapitalize = "none";
  field.setAttribute("autocorrect", "off");
  button.setAttribute("aria-controls", field.id);
  field.after(button);

  function reveal(visible) {
    field.type = visible ? "text" : "password";
    button.setAttribute("aria-label", (visible ? "Hide " : "Show ") + label);
  }
  const conceal = () => reveal(false);
  conceal();
  button.addEventListener("pointerdown", event => {
    // Keep the keyboard and caret in the field when tapping the eye while typing.
    if (document.activeElement === field) event.preventDefault();
  });
  button.addEventListener("click", () => reveal(field.type === "password"));
  field.form.addEventListener("reset", conceal);
  field.form.addEventListener("submit", conceal);
  const details = field.closest("details");
  details?.addEventListener("toggle", () => { if (!details.open) conceal(); });
  document.addEventListener("visibilitychange", () => { if (document.hidden) conceal(); });
}

function watchConfirmation(firstId, repeatId) {
  const first = byId(firstId);
  const repeat = byId(repeatId);
  const hint = byId(repeatId + "-hint");
  function report(mismatch) {
    if (mismatch) repeat.setAttribute("aria-invalid", "true");
    else repeat.removeAttribute("aria-invalid");
    const message = mismatch ? "Passphrases don’t match." : "";
    if (hint.textContent !== message) hint.textContent = message;
  }
  // A matching prefix is still in progress. Submission requires exact equality.
  const check = () => report(!first.value.startsWith(repeat.value));
  first.addEventListener("input", check);
  repeat.addEventListener("input", check);
  repeat.form.addEventListener("reset", () => report(false));
}

document.querySelectorAll(".passphrase-field input").forEach(addPassphraseToggle);
watchConfirmation("passphrase", "confirmation");
watchConfirmation("rotation-next", "rotation-confirmation");
watchConfirmation("recovery-next", "recovery-confirmation");

function closeForTravel() {
  if (travelClosed && !vault && !key) return;
  discardPendingKit();
  travelClosed = true;
  vault = undefined;
  recoveryControls.clear();
  checkout = undefined;
  clearCheckout();
  renderCheckout();
  lock();
}

async function refreshTravel() {
  if (!csrf) return;
  const read = ++travelRead;
  const policy = await api("/v1/travel");
  if (read === travelRead) await applyTravel(policy, read, false);
}

async function acceptTravelChange(policy) {
  if (!csrf) return;
  await applyTravel(policy, ++travelRead, true);
}

function broadcastTravel({ vaultId, generation, restricted }) {
  if (vaultId) vaultChanges?.postMessage({ type: "travel", vaultId, generation, restricted });
}

async function applyTravel(policy, read, announce) {
  const changed = travel && (travel.generation !== policy.generation || travel.restricted !== policy.restricted);
  const wasClosed = travelClosed;
  travel = policy;
  if (sessionReady) travelControls.render(policy);

  if (policy.restricted || changed) closeForTravel();
  const notify = changed || (policy.restricted && !wasClosed);
  if (notify) broadcastTravel(policy);
  try {
    if (await purgeTravelCopy(policy) && !notify) broadcastTravel(policy);
  } catch {
    if (read === travelRead) status("Could not verify removal of the offline vault copy.");
    return;
  }
  if (read !== travelRead) return;
  if (policy.restricted) {
    if (announce || changed || !wasClosed) status("This vault is unavailable during travel.");
  } else if (travelClosed) {
    await reopenAfterTravel(read);
  } else if (announce) {
    status("Travel settings updated.");
  }
}

async function reopenAfterTravel(read) {
  const latest = await api("/v1/vault");
  if (read !== travelRead) return;
  vault = latest;
  await recoveryControls.refresh(() => read === travelRead).catch(() => {});
  if (read !== travelRead) return;
  travelClosed = false;
  configureUnlock();
  lock();
  status("Travel restrictions are off. Unlock to restore vault access.");
}

async function handleTravelDenial(error) {
  closeForTravel();
  status("This vault is unavailable during travel.");
  try {
    if (error.travelPolicy) {
      broadcastTravel(error.travelPolicy);
      await purgeTravelCopy(error.travelPolicy);
    } else if (await suspendOfflineUnlock()) {
      vaultChanges?.postMessage("lock");
    }
  } catch {
    status("Vault locked. Offline browser storage could not be checked.");
  }
}

async function travelDenied(error) {
  await handleTravelDenial(error);
  observeTravel();
}

function observeTravel() {
  // A local vault can remain reachable while the browser reports offline.
  // Let the service confirm a signed-in session or report its retirement.
  if (!csrf) return;
  const session = csrf;
  void refreshTravel().catch(async error => {
    if (csrf !== session || !(error instanceof RequestError)) return;
    if (error.statusCode === 423) await handleTravelDenial(error);
    if (error.statusCode === 401) sessionEnded(false);
  });
}

function run(operation, failure) {
  return async event => {
    event?.preventDefault();
    if (busy || !autoLock.check()) return;
    busy = true;
    const started = epoch;
    const active = () => epoch === started && autoLock.check();
    status("");
    try {
      await operation(active);
    } catch (error) {
      if (!active()) return;
      if (error instanceof RequestError && error.statusCode === 401) {
        sessionEnded();
      } else if (error instanceof RequestError && error.statusCode === 423) {
        await travelDenied(error);
      } else if (error instanceof RequestError && error.statusCode === 409) {
        status("The record changed or reached its storage limit. Any unsaved changes are still in the form. Lock and unlock to refresh.");
      } else if (error instanceof AttachmentError || error instanceof OrganizationError) {
        status(error.message);
      } else if (error instanceof TotpSetupError) {
        status("Enter a valid Base32 setup key and the settings supplied by the site.");
      } else {
        status(failure);
      }
    } finally {
      busy = false;
    }
  };
}

const itemPath = id => "/v1/vault/" + vault.id + "/items" + (id ? "/" + id : "");

const collectionsPath = () => "/v1/vault/" + vault.id + "/collections";

function currentFilters() {
  return { query: byId("search").value.trim(), tag: byId("tag-filter").value, mode: byId("view-filter").value };
}

function renderTags(selectedTag = byId("tag-filter").value) {
  const select = byId("tag-filter");
  const mode = byId("view-filter").value;
  const scoped = entries.filter(entry => entry.summary && Boolean(entry.archived) === (mode === "archive"));
  select.replaceChildren(new Option("All tags", ""),
    ...availableTags(scoped, selectedTag).map(name => new Option(name, name)));
  select.value = selectedTag;
  select.disabled = mode === "trash";
}

function renderCollections(selectedName = "") {
  const select = byId("collection");
  select.replaceChildren(new Option("Choose a collection", ""),
    ...collections.map(({ name }) => new Option(name, name)));
  select.value = selectedName;
  byId("collection-name").value = selectedName;
  byId("delete-collection").hidden = !selectedName;
}

function applyFilters({ query, tag, mode }) {
  byId("search").value = query;
  byId("view-filter").value = mode;
  renderTags(tag);
  renderList();
}

async function readCollections(active) {
  const stored = await api(collectionsPath());
  if (!active()) return;
  const saved = stored ? await openCollections(key, vault.id, stored) : [];
  return { saved, version: stored?.version ?? 0 };
}

async function saveCollections(active, next, selectedName) {
  const sealed = await sealCollections(key, vault.id, collectionsVersion + 1, next);
  if (!active()) return;
  const result = await api(collectionsPath(), { method: "PUT", payload: { expectedVersion: collectionsVersion, sealed } });
  if (!active()) return;
  collections = next;
  collectionsVersion = result.version;
  renderCollections(selectedName);
}

let searchAnnouncementTimer;

function renderList() {
  const filters = currentFilters();
  if (selected?.archived && filters.mode !== "archive" && !editing) {
    selected = undefined;
    concealDetail();
    renderCheckout();
  }
  const matching = filterEntries(entries, filters);
  const buttons = [];
  for (const entry of matching) {
    const title = entry.summary?.title ?? "Deleted item";
    const li = document.createElement("li");
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = title;
    if (selected?.id === entry.id) button.setAttribute("aria-current", "true");
    button.onclick = () => { if (!busy) select(entry, { focus: true }); };
    li.append(button);
    buttons.push(li);
  }
  byId("items").replaceChildren(...buttons);

  const count = byId("empty-results");
  const suffix = matching.length === 1 ? "" : "s";
  const message = matching.length ? matching.length + " matching item" + suffix + "." : "No matching items.";
  if (count.textContent !== message) count.textContent = message;

  const announcement = byId("search-announcement");
  clearTimeout(searchAnnouncementTimer);
  if (announcement.textContent !== message) {
    // Wait for the user's input to settle before announcing the updated count.
    searchAnnouncementTimer = setTimeout(() => {
      if (key && !byId("unlocked").hidden) announcement.textContent = message;
    }, 300);
  }
}

async function readEntries(active) {
  const list = await api(itemPath());
  if (!active()) return;
  return Promise.all(list.map(async row => ({ ...row, summary: row.envelope
    ? await openItemSummary(key, vault.id, row.id, row) : null })));
}

async function reload(active) {
  const snapshots = await readEntries(active);
  if (!active()) return;
  entries = snapshots;
  clearHealthReport();
  renderTags();
  renderList();
}

function clearHealthReport() {
  const coverage = byId("health-coverage");
  coverage.textContent = "";
  coverage.hidden = true;
  byId("health-summary").textContent = "";
  byId("health-findings").replaceChildren();
}

function healthResult({ id, title, flags }) {
  const row = document.createElement("li");
  const item = document.createElement("button");
  item.type = "button";
  item.textContent = title;
  item.onclick = () => {
    const current = entries.find(entry => entry.id === id);
    if (key && !busy && current && autoLock.check()) select(current, { focus: true });
  };
  const list = document.createElement("ul");
  for (const flag of flags) {
    const finding = document.createElement("li");
    finding.textContent = healthMessages[flag];
    list.append(finding);
  }
  row.append(item, list);
  return row;
}

byId("health-form").onsubmit = run(async active => {
  if (!key) return;
  clearHealthReport();
  const file = byId("health-catalog").files[0];
  let catalog;
  if (file) {
    try {
      catalog = await readSiteCatalog(file);
    } catch {
      if (active()) status("Choose a valid version 1 site catalog up to 1 MiB.");
      return;
    }
  }
  if (!active()) return;
  await reload(active);
  if (!active()) return;
  const findings = await inspectCredentialHealth(entries, catalog,
    entry => openItemSecret(key, vault.id, entry.id, entry, "login"), active);
  if (!active()) return;
  const coverage = byId("health-coverage");
  coverage.textContent = catalog ? "Site catalog dated " + catalog.asOf + " (" + catalog.sites.size + " hosts)."
    : "Site checks require a catalog.";
  coverage.hidden = false;
  byId("health-findings").replaceChildren(...findings.map(healthResult));
  byId("health-summary").textContent = findings.length ? "Logins with findings: " + findings.length + "."
    : "No findings in the checks run.";
}, "Could not scan these logins.");

function incidentButton(label, click) {
  const button = document.createElement("button");
  button.type = "button";
  button.textContent = label;
  button.onclick = click;
  return button;
}

const incidentActionNames = {
  "change-password": "Change the password",
  "review-sessions": "Review sessions",
  "replace-factors": "Replace affected sign-in factors",
  "replace-recovery-codes": "Replace recovery codes",
  "review-activity": "Review account activity",
  "contact-payment-provider": "Contact the payment provider",
  "review-identity": "Review identity exposure",
  "rotate-api-access": "Rotate API access",
  "review-agent-grants": "Review agent grants",
};

const incidentActionHelp = {
  "change-password": "Open the saved HTTPS site without sending a password from openPass. Handle sign-in, CAPTCHA and second factors yourself. Submit a change deliberately, confirm whether the site accepted it, then update the saved login separately. This guided result is owner-reported, not independently verified.",
  "review-sessions": "Review active sessions at the provider and end unfamiliar sessions. Record what you did; a report does not prove that a session was accessed.",
  "replace-factors": "Review the affected account's sign-in factors at its provider. Replace a factor only when the provider confirms it is affected.",
  "replace-recovery-codes": "Review recovery codes at the provider. Replace affected codes and store the new codes through the normal vault flow.",
  "review-activity": "Review this account's activity at its provider. Record suspicious activity through the provider's own process.",
  "contact-payment-provider": "Contact the payment provider through a verified channel and follow its guidance for the affected payment data.",
  "review-identity": "Review the reported identity data and use the relevant identity provider or authority's recovery process.",
  "rotate-api-access": "Review affected API credentials with their custodian. Rotate and revoke them through the provider's authorized workflow.",
  "review-agent-grants": "Review affected agent grants with their custodian. Revoke or replace only grants in the reported scope.",
};

function renderIncidentHistory() {
  if (!key || byId("unlocked").hidden) return;
  const list = incidentRows.map(row => {
    const li = document.createElement("li");
    const heading = document.createElement("h3");
    heading.textContent = row.view.report.host + " — " +
      (row.view.status === "source-on-hold" ? "source needs review" : row.view.status);
    const evidence = document.createElement("p");
    evidence.textContent = "Reported " + row.view.report.reportedOn + " by " +
      row.view.report.source + ". " + (row.view.sourceHold ?
        "The earlier report remains in history while its source is checked. " :
        row.view.status === "no-current-match" ?
          "No saved login currently matches this report. Earlier response work remains in history; no new alert is based on this case. " :
        row.view.report.state === "retracted" ?
          "The source retracted this notice. Earlier response work is preserved; a retraction does not undo changes already made. " :
          "Potentially affected accounts need review. ") +
      row.view.outstanding + " outstanding, " + row.view.resolved + " resolved.";
    li.append(heading, evidence);
    const notice = document.createElement("p");
    notice.textContent = "Source notice: " + row.view.report.notice + ".";
    li.append(notice);
    const reportDetails = document.createElement("p");
    reportDetails.textContent = "Report revision " + row.view.report.revision +
      ". Reported categories: " + (row.view.report.types.length ?
        row.view.report.types.join(", ") : "none in the current notice") + ".";
    li.append(reportDetails);
    const relationships = document.createElement("ul");
    relationships.setAttribute("aria-label", "Saved login relationships in Personal for " + row.view.report.host);
    for (const match of row.view.matches) {
      const current = entries.find(entry => entry.id === match.itemId &&
        entry.version === match.itemVersion && !entry.archived && !entry.trashed &&
        entry.summary?.type === "login");
      const relationship = document.createElement("li");
      const label = current ? current.summary.title + " (" +
        (current.summary.username || "account not supplied") + ")" : "Saved login needs rechecking";
      relationship.textContent = match.relationship === "affected"
        ? label + ": saved service was matched to this report. This source has not confirmed account exposure."
        : label + ": linked only by password reuse in this record; this login's service was not reported in this notice.";
      relationships.append(relationship);
    }
    if (relationships.childElementCount) li.append(relationships);
    const timeline = document.createElement("details");
    const timelineSummary = document.createElement("summary");
    timelineSummary.textContent = "Source update history (open to load)";
    const timelineList = document.createElement("ol");
    timelineList.setAttribute("aria-label", "Source updates for " + row.view.report.host);
    const timelineStatus = document.createElement("p");
    timelineStatus.setAttribute("role", "status");
    timeline.append(timelineSummary, timelineList, timelineStatus);
    const loadTimeline = run(async active => {
      if (!key || !timeline.isConnected) return;
      timelineStatus.textContent = "Loading protected source updates.";
      const result = await readOwnerIncidentTimeline(api, key, vault.id, row, active);
      if (!active() || !timeline.isConnected || !timeline.open || !result) return;
      const updates = result.events.map(event => {
        const update = document.createElement("li");
        update.textContent = event.observedAt.slice(0, 10) + ": " + event.kind +
          " — revision " + (event.revision ?? "unknown") +
          ", categories " + (event.types.length ? event.types.join(", ") : "none") +
          (event.reason ? ", reason " + event.reason.replaceAll("-", " ") : "") + ".";
        return update;
      });
      timelineList.replaceChildren(...updates);
      timelineSummary.textContent = "Source update history (" + updates.length + ")";
      timelineStatus.textContent = result.complete ?
        "Complete source update history for this incident." :
        "Earlier source updates are unavailable in this record. The current report and response work remain available.";
      timeline.dataset.loaded = "true";
    }, "Could not load source update history. Check your connection and try again.");
    timeline.addEventListener("toggle", event => {
      if (timeline.open && !timeline.dataset.loaded) void loadTimeline(event);
    });
    li.append(timeline);
    if (row.view.inbox.updated && !row.view.sourceHold) {
      const update = document.createElement("p");
      update.textContent = "This notice changed. Review the current categories and response steps. Earlier completed work remains in history.";
      li.append(update);
    }
    if (row.view.sourceHold) {
      const sourceStatus = document.createElement("p");
      sourceStatus.textContent = row.view.sourceHold.reason === "retired" ?
        "Source review needed: HIBP retired this catalog entry. This does not prove the breach was false. Previous response work is preserved; no new alert is based on this entry." :
        "Source review needed: the latest catalog no longer qualifies this entry (" +
          row.view.sourceHold.reason.replaceAll("-", " ") +
          "). Previous response work is preserved; no new alert is based on it.";
      li.append(sourceStatus);
    }
    if (row.view.report.source === "Have I Been Pwned") {
      const attribution = document.createElement("a");
      attribution.href = "https://haveibeenpwned.com/PwnedWebsites";
      attribution.textContent = "Source: Have I Been Pwned breach catalog";
      attribution.rel = "noopener noreferrer";
      li.append(attribution);
    }
    const checklist = document.createElement("ul");
    checklist.setAttribute("aria-label", "Current response steps for " + row.view.report.host);
    for (const step of row.view.actions) {
      const item = step.itemId && entries.find(entry => entry.id === step.itemId &&
        (entry.version === step.itemVersion ||
          step.guided?.stage === "site-accepted" && entry.version === step.itemVersion + 1) &&
        !entry.archived && !entry.trashed && entry.summary?.type === "login");
      const detail = document.createElement("li");
      const actionLabel = incidentActionNames[step.kind] +
        (step.itemId ? item ? " for " + item.summary.title : " for a login that needs rechecking" : "");
      detail.textContent = actionLabel +
        " — " + step.state + (step.evidence ? " (" + step.evidence + ")" : "");
      const help = document.createElement("p");
      help.textContent = incidentActionHelp[step.kind];
      detail.append(help);
      if (step.reason) {
        const reason = document.createElement("p");
        reason.textContent = "Reason marked inapplicable: " + step.reason;
        detail.append(reason);
      }
      if (!row.view.sourceHold && row.view.report.state === "active" &&
          ["outstanding", "pending"].includes(step.state)) {
        if (step.kind === "change-password") {
          if (step.state === "outstanding" && item?.version === step.itemVersion) {
            detail.append(incidentButton("Start guided website change",
              saveGuidedPasswordAction(row.id, step.id, "start")));
            detail.append(incidentButton("Open " + item.summary.title + " for manual password change",
              () => select(item, { focus: true })));
          }
          if (step.guided) {
            const guidance = document.createElement("p");
            guidance.textContent = "Account " + step.guided.account + " at " + step.origin +
              ". Website outcome: " + step.guided.stage.replaceAll("-", " ") +
              ". This incident step remains pending until the site outcome and saved login are checked.";
            detail.append(guidance);
            const link = document.createElement("a");
            link.href = step.origin;
            link.target = "_blank";
            link.rel = "noopener noreferrer";
            link.referrerPolicy = "no-referrer";
            link.textContent = "Open saved HTTPS site in a new tab";
            detail.append(link);
            if (step.guided.stage !== "site-accepted") {
              const instruction = document.createElement("p");
              instruction.textContent = "Submit any password change on the site yourself. If the result is uncertain, check which password works before doing anything again. openPass will not replay a submission.";
              detail.append(instruction);
              if (step.guided.stage === "site-handoff") {
                detail.append(incidentButton("I submitted, but the result is uncertain",
                  saveGuidedPasswordAction(row.id, step.id, "uncertain")));
              }
              detail.append(incidentButton("I submitted and confirmed the new password works",
                saveGuidedPasswordAction(row.id, step.id, "accepted")));
              detail.append(incidentButton("I checked the site and no change occurred",
                saveGuidedPasswordAction(row.id, step.id, "unchanged")));
            } else if (item?.version === step.itemVersion) {
              const instruction = document.createElement("p");
              instruction.textContent = "Now update this saved login separately. The incident remains pending until you save and recheck it.";
              detail.append(instruction);
              detail.append(incidentButton("Open saved login to update", () =>
                select(item, { focus: true })));
            } else if (item?.version === step.itemVersion + 1) {
              const instruction = document.createElement("p");
              instruction.textContent = "After checking the saved password works at the site, confirm this separate vault update. This records your report, not an independent site verification.";
              detail.append(instruction);
              detail.append(incidentButton("I checked the saved password at the site",
                saveGuidedPasswordAction(row.id, step.id, "complete")));
            } else {
              const warning = document.createElement("p");
              warning.textContent = "The saved login changed or is unavailable. Keep this step pending and refresh history before deciding what worked at the site.";
              detail.append(warning);
            }
          }
        } else if (step.kind !== "change-password") {
          const confirm = incidentButton("Confirm external step completed", saveIncidentAction(row.id,
            step.id, { state: "owner-reported", evidence: "owner-confirmed" }));
          confirm.setAttribute("aria-label", "Confirm completed: " + actionLabel +
            " at " + row.view.report.host);
          detail.append(confirm);
        }
        if (!step.guided) {
          const reason = document.createElement("input");
          reason.type = "text";
          reason.maxLength = 300;
          reason.minLength = 8;
          reason.required = true;
          reason.setAttribute("aria-label", "Reason " + actionLabel +
            " is inapplicable at " + row.view.report.host);
          const mark = incidentButton("Mark step inapplicable", event => {
            if (!reason.reportValidity()) return;
            void saveIncidentAction(row.id, step.id, { state: "inapplicable",
              reason: reason.value })(event);
          });
          mark.setAttribute("aria-label", "Mark inapplicable: " + actionLabel +
            " at " + row.view.report.host);
          detail.append(reason, mark);
        }
      }
      checklist.append(detail);
    }
    li.append(checklist);
    if (row.view.retiredActions.length) {
      const prior = document.createElement("details");
      const summary = document.createElement("summary");
      summary.textContent = "Earlier response steps (" + row.view.retiredActions.length + ")";
      const priorList = document.createElement("ul");
      priorList.setAttribute("aria-label", "Earlier response steps for " + row.view.report.host);
      for (const step of row.view.retiredActions) {
        const previous = document.createElement("li");
        previous.textContent = incidentActionNames[step.kind] +
          (step.origin ? " for a previously matched login at " + new URL(step.origin).hostname : "") +
          " — " + step.state + (step.evidence ? " (" + step.evidence + ")" : "");
        priorList.append(previous);
      }
      prior.append(summary, priorList);
      li.append(prior);
    }
    const actions = document.createElement("div");
    actions.className = "actions";
    if (!row.view.inbox.read || row.view.inbox.updated) {
      actions.append(incidentButton("Mark read", saveIncidentDecision(row.id, { kind: "read" })));
    }
    actions.append(incidentButton(row.view.inbox.dismissed ? "Reopen notice" : "Dismiss notice",
      saveIncidentDecision(row.id, { kind: row.view.inbox.dismissed ? "reopen" : "dismiss" })));
    const reminder = document.createElement("input");
    reminder.type = "date";
    reminder.value = row.view.inbox.reminderOn ?? "";
    reminder.setAttribute("aria-label", "Reminder date for " + row.view.report.host);
    actions.append(reminder, incidentButton("Set reminder", event => {
      if (!reminder.value) return;
      void saveIncidentDecision(row.id, { kind: "remind", on: reminder.value })(event);
    }));
    if (row.view.inbox.reminderOn) {
      actions.append(incidentButton("Clear reminder", saveIncidentDecision(row.id, { kind: "clear-reminder" })));
    }
    li.append(actions);
    return li;
  });
  byId("incident-history-list").replaceChildren(...list);
  byId("incident-history-status").textContent = incidentRows.length
    ? incidentRows.length + " reported incident" + (incidentRows.length === 1 ? "" : "s") + " in Personal."
    : "No reported incidents are stored for Personal. This is not an audit result.";
}

const loadIncidentHistory = run(async active => {
  if (!key || byId("unlocked").hidden) return;
  const rows = await readOwnerIncidentHistory(api, key, vault.id, active);
  if (!active() || !rows) return;
  let monitoring;
  try {
    monitoring = await readOwnerBreachMonitoring(api, key, vault.id, active);
  } catch (error) {
    if (error instanceof RequestError) throw error;
  }
  if (!active()) return;
  incidentRows = rows;
  renderIncidentHistory();
  if (monitoring) {
    renderIncidentCoverage(monitoring.policy);
    showIncidentMonitoringSettings(monitoring.policy);
  }
  else byId("incident-coverage-status").textContent =
    "Audit coverage unavailable. No all-clear can be shown; refresh after checking your connection.";
}, "Could not load incident history. Check your connection and try again.");

function showIncidentReturnHint() {
  if (!csrf || travelClosed || !sessionReady || !incidentReviewHintPending()) return;
  const landing = byId("security-review-return");
  if (!landing.hidden) return;
  landing.hidden = false;
  byId("security-review-title").focus();
}

byId("security-review-vaults").onclick = () => openAccountView("vaults-view");
byId("security-review-dismiss").onclick = () => {
  clearIncidentReviewHint();
  byId("security-review-return").hidden = true;
};

byId("security-review-personal").onclick = run(async active => {
  if (!key || byId("unlocked").hidden || byId("security-review-return").hidden) return;
  clearIncidentReviewHint();
  byId("security-review-return").hidden = true;
  const currentKey = key;
  const vaultId = vault.id;
  const unavailable = "Personal incident history could not be opened. Check access and refresh incident history.";
  try {
    const target = await incidentNoticeTarget(active);
    if (!active() || key !== currentKey || vault?.id !== vaultId) return;
    if (!target) { status(unavailable); return; }
    const permission = target.channel === "android" ?
      await androidIncidentPermissionStatus({ active }) : globalThis.Notification?.permission;
    if (!active() || key !== currentKey || vault?.id !== vaultId) return;
    const [monitoring, snapshot, rows] = await Promise.all([
      readOwnerBreachMonitoring(api, currentKey, vaultId, active),
      readHibpSnapshot(),
      readOwnerIncidentHistory(api, currentKey, vaultId, active),
    ]);
    if (!active() || key !== currentKey || vault?.id !== vaultId) return;
    if (!monitoring || !rows || !canOpenIncidentReview({ policy: monitoring.policy,
      target, permission, snapshot, entries,
      history: rows, vaultId })) {
      status(unavailable);
      return;
    }
    incidentRows = rows;
    renderIncidentHistory();
    showIncidentMonitoringSettings(monitoring.policy);
    const panel = byId("incident-history-panel");
    panel.open = true;
    panel.querySelector("summary")?.focus();
    status("Security incident history opened after checking current access.");
  } catch (error) {
    if (!active()) return;
    if (error instanceof RequestError && [401, 423].includes(error.statusCode)) throw error;
    status(unavailable);
  }
}, "Could not check the security notice. Try again from the current vault.");

function showIncidentMonitoringSettings(policy) {
  checkBreachMonitoring(policy);
  byId("incident-monitoring-enabled").checked = policy.enabled;
  byId("incident-monitoring-schedule").value = policy.auditSchedule;
  void showIncidentNoticeChoice(policy);
}

async function incidentNoticeTarget(active) {
  const android = Boolean(globalThis.openPassNotice);
  const id = android ? await androidIncidentTargetId({ active }) :
    await browserIncidentTargetId();
  return active() && id ? { id, channel: android ? "android" : "browser" } : null;
}

async function deliverIncidentNotice(active, currentKey, vaultId) {
  const target = await incidentNoticeTarget(active);
  if (!active() || !target) return;
  return deliverOwnerIncidentNotice({ api, key: currentKey, vaultId, target, active,
    readScope: readEntries });
}

async function showIncidentNoticeChoice(policy) {
  incidentNoticePolicy = policy;
  const render = ++incidentNoticeRender;
  const started = epoch;
  const currentKey = key;
  const vaultId = vault?.id;
  const active = () => render === incidentNoticeRender && epoch === started &&
    key === currentKey && vault?.id === vaultId &&
    !byId("unlocked").hidden && Boolean(csrf);
  if (!active()) return;
  const panel = byId("incident-notice-choice");
  panel.hidden = false;
  const enable = byId("incident-notice-on");
  const disable = byId("incident-notice-off");
  enable.disabled = !policy.enabled;
  enable.hidden = false;
  disable.hidden = true;
  const output = byId("incident-notice-status");
  output.textContent = policy.enabled ? "Checking this device's notice choice…" :
    "Turn on automatic local checks before choosing device notices.";
  if (!policy.enabled) return;
  try {
    const target = await incidentNoticeTarget(active);
    if (!active()) return;
    if (!target) {
      enable.disabled = true;
      output.textContent = "Device notices are unavailable here. Private history is still available.";
      return;
    }
    const allowed = breachAlertAllowed(policy, target);
    enable.hidden = allowed;
    disable.hidden = !allowed;
    output.textContent = allowed ? "Generic notices are enabled for this device." :
      "Device notices are off. Choosing them will request notification permission.";
  } catch {
    if (active()) {
      enable.disabled = true;
      output.textContent = "Could not read this device's notice setting. Refresh history to retry.";
    }
  }
}

function stopIncidentMonitoring() {
  clearInterval(incidentMonitoringTimer);
  clearTimeout(incidentMonitoringStart);
  incidentMonitoringTimer = undefined;
  incidentMonitoringStart = undefined;
}

function queueIncidentMonitoringCycle() {
  if (incidentMonitoringTask) return;
  incidentMonitoringTask = runIncidentMonitoringCycle().finally(() => {
    incidentMonitoringTask = undefined;
  });
}

function incidentMonitoringViewAvailable() {
  return !document.hidden && !busy && !editing && !byId("device-settings").open &&
    !document.querySelector("dialog[open]");
}

async function restoreScheduledAccountProgress(current, vaultId, active) {
  if (!accountAuditBinding || !["daily", "weekly"].includes(current.policy.auditSchedule) ||
      !current.policy.lastAudit?.complete || fullBreachAuditDue(current.policy)) return;
  try {
    const catalog = await readHibpSnapshot();
    if (!active() || !catalog) return;
    const head = await readOwnerBreachMonitoringHead(api, vaultId, active);
    if (!active() || !head) return;
    const directory = await api("/v1/vault-directory");
    if (!active()) return;
    recoverScheduledAccountHibpProgress(accountAuditBinding,
      inventoryHibpAuditScopes(directory, vaultId), current.policy, current.version,
      head, catalog);
  } catch {
    if (active()) byId("incident-monitoring-status").textContent =
      "Account-wide progress could not be restored. Open Personal and run a new full audit when connected.";
  }
}

// The owner must be signed in and unlocked for each check. A timer is only a
// wake-up hint; the latest encrypted policy and fresh item scope are read again
// before a public catalog request. Nothing runs while the page is hidden.
function scheduleIncidentMonitoring() {
  stopIncidentMonitoring();
  if (!key || byId("unlocked").hidden) return;
  const started = epoch;
  const currentKey = key;
  const vaultId = vault.id;
  const active = () => epoch === started && key === currentKey && vault?.id === vaultId &&
    !byId("unlocked").hidden && Boolean(csrf);
  const initialize = async () => {
    if (!active()) return;
    if (!incidentMonitoringViewAvailable()) {
      incidentMonitoringStart = setTimeout(initialize, 60_000);
      return;
    }
    try {
      const current = await readOwnerBreachMonitoring(api, currentKey, vaultId, active);
      if (!active() || !current) return;
      if (current.policy.enabled) await restoreScheduledAccountProgress(current, vaultId, active);
      if (!active()) return;
      renderIncidentCoverage(current.policy);
      if (!current.policy.enabled) return;
      incidentMonitoringTimer = setInterval(() => {
        if (incidentMonitoringViewAvailable()) queueIncidentMonitoringCycle();
      }, 60_000);
      if (incidentMonitoringViewAvailable()) queueIncidentMonitoringCycle();
    } catch (error) {
      if (!active()) return;
      if (error instanceof RequestError && error.statusCode === 401) sessionEnded();
      else if (error instanceof RequestError && error.statusCode === 423) await travelDenied(error);
      else if (error instanceof RequestError && error.statusCode === 403) {
        stopIncidentMonitoring();
        byId("incident-monitoring-status").textContent =
          "Automatic checks are unavailable for this vault. Refresh your access before retrying.";
      } else {
        byId("incident-monitoring-status").textContent =
          "Could not check monitoring settings. No automatic audit was run. Retry when connected.";
        incidentMonitoringStart = setTimeout(initialize, 60_000);
      }
    }
  };
  incidentMonitoringStart = setTimeout(initialize, 5000);
}

async function runIncidentMonitoringCycle() {
  if (!incidentMonitoringViewAvailable() || !key || byId("unlocked").hidden || !autoLock.check()) return;
  busy = true;
  const started = epoch;
  const currentKey = key;
  const vaultId = vault.id;
  const active = () => epoch === started && key === currentKey && vault?.id === vaultId &&
    !byId("unlocked").hidden && Boolean(csrf) && autoLock.check();
  const controller = new AbortController();
  incidentMonitoringController = controller;
  let latestPolicy;
  try {
    const current = await readOwnerBreachMonitoring(api, currentKey, vaultId, active);
    if (!active() || !current) return;
    latestPolicy = current.policy;
    if (!current.policy.enabled) {
      stopIncidentMonitoring();
      showIncidentMonitoringSettings(current.policy);
      renderIncidentCoverage(current.policy);
      return;
    }
    const snapshot = await readHibpSnapshot();
    if (!active()) return;
    const now = Date.now();
    if (!breachCatalogRefreshDue(current.policy, snapshot?.fetchedAt ?? null, now) &&
        !fullBreachAuditDue(current.policy, now)) {
      if (current.policy.externalAlerts) {
        const history = await readOwnerIncidentHistory(api, currentKey, vaultId, active);
        if (!active() || !history) return;
        if (history.some(row => hasUnqueuedExternalAlerts(row.record))) {
          const scope = await readEntries(active);
          if (!active() || !scope) return;
          await runManualHibpAudit({ api, key: currentKey, vaultId, entries: scope,
            active, recheck: () => readEntries(active), signal: controller.signal,
            queueExternal: true });
          if (!active()) return;
          const rows = await readOwnerIncidentHistory(api, currentKey, vaultId, active);
          if (!active() || !rows) return;
          incidentRows = rows;
          renderIncidentHistory();
        }
        await deliverIncidentNotice(active, currentKey, vaultId);
      }
      return;
    }
    const scope = await readEntries(active);
    if (!active() || !scope) return;
    let accountRun;
    let directoryUnavailable = false;
    if (fullBreachAuditDue(current.policy, now) && accountAuditBinding) {
      try {
        const directory = await api("/v1/vault-directory");
        if (!active()) return;
        accountRun = startAccountHibpProgress(accountAuditBinding,
          inventoryHibpAuditScopes(directory, vaultId), new Date().toISOString(),
          sessionStorage, current.version);
      } catch {
        clearAccountHibpProgress();
        directoryUnavailable = true;
      }
    }
    const outcome = await runOptedInBreachCycle({ api, key: currentKey, vaultId, entries: scope,
      current, active, recheck: () => readEntries(active), signal: controller.signal });
    if (!active() || !outcome) return;
    if (accountRun && accountAuditBinding && outcome.current) {
      accountRun = advanceAccountHibpScheduledPolicy(accountAuditBinding,
        accountRun.startedAt, current.version, outcome.current.version);
    }
    if (outcome.current) renderIncidentCoverage(outcome.current.policy);
    if (outcome.result?.changed) {
      const rows = await readOwnerIncidentHistory(api, currentKey, vaultId, active);
      if (!active() || !rows) return;
      incidentRows = rows;
      renderIncidentHistory();
    }
    const coverageHead = outcome.state === "complete"
      ? await readOwnerBreachMonitoringHead(api, vaultId, active) : null;
    if (!active()) return;
    if (accountRun && accountAuditBinding) {
      recordAccountHibpScope(accountAuditBinding, { kind: "personal", id: vaultId },
        outcome.current && coverageHead?.version === outcome.current.version
          ? outcome.current.policy.lastAudit : null, coverageHead);
    }
    if (outcome.state === "complete" && !coverageHead?.current) {
      byId("incident-monitoring-status").textContent =
        "Personal scope changed after the scheduled check. Its coverage is pending; retry while unlocked.";
    } else if (outcome.state === "incomplete") byId("incident-monitoring-status").textContent =
      "Automatic local check incomplete. No all-clear was recorded; retry while unlocked.";
    else if (outcome.state === "complete" || outcome.state === "matched") {
      byId("incident-monitoring-status").textContent = outcome.state === "complete"
        ? "Scheduled full Personal audit completed locally."
        : "Public catalog refreshed and saved sites checked locally.";
    }
    if (accountRun && accountAuditBinding) {
      byId("incident-monitoring-status").textContent += accountHibpProgressMessage(
        readAccountHibpProgress(accountAuditBinding));
    } else if (directoryUnavailable) {
      byId("incident-monitoring-status").textContent +=
        " Other authorized vaults could not be inventoried; account-wide coverage is pending.";
    }
    if (current.policy.externalAlerts) await deliverIncidentNotice(active, currentKey, vaultId);
  } catch (error) {
    if (!active()) return;
    if (error instanceof RequestError && error.statusCode === 401) sessionEnded();
    else if (error instanceof RequestError && error.statusCode === 423) await travelDenied(error);
    else if (error instanceof RequestError && error.statusCode === 403) {
      stopIncidentMonitoring();
      byId("incident-monitoring-status").textContent =
        "Automatic checks stopped because this account cannot access monitoring settings.";
    }
    else byId("incident-monitoring-status").textContent = latestPolicy
      ? describeBreachAuditFailure(latestPolicy,
        error instanceof RequestError || error?.message === "Personal login scope changed during audit"
          ? "access" : "source")
      : "Automatic local check could not finish. Refresh history and retry while connected and unlocked.";
  } finally {
    if (incidentMonitoringController === controller) incidentMonitoringController = undefined;
    busy = false;
  }
}

const saveIncidentMonitoringSettings = run(async active => {
  if (!key || byId("unlocked").hidden) return;
  const current = await readOwnerBreachMonitoring(api, key, vault.id, active);
  if (!active() || !current) return;
  const policy = setBreachMonitoringChoice(current.policy,
    byId("incident-monitoring-enabled").checked,
    byId("incident-monitoring-schedule").value);
  const saved = await saveOwnerBreachMonitoring(api, key, vault.id, current, policy, active);
  if (!active() || !saved) return;
  // Any policy change invalidates the scheduled version carried by another
  // same-tab scope. A new due cycle will inventory scopes again.
  clearAccountHibpProgress();
  showIncidentMonitoringSettings(saved.policy);
  renderIncidentCoverage(saved.policy);
  byId("incident-monitoring-status").textContent = saved.policy.enabled
    ? "Automatic local checks enabled while Personal is unlocked. Choose device notices separately."
    : "Automatic local checks turned off and device notice choices cleared.";
  scheduleIncidentMonitoring();
}, "Could not save monitoring settings. Refresh them before trying again.");
byId("incident-monitoring-form").onsubmit = async event => {
  event.preventDefault();
  // Turning checks off takes priority over a pending public fetch. Wait for
  // the aborted cycle before writing the encrypted opt-out policy.
  if (!byId("incident-monitoring-enabled").checked && incidentMonitoringTask) {
    incidentMonitoringController?.abort();
    await incidentMonitoringTask;
  }
  await saveIncidentMonitoringSettings(event);
};

const enableIncidentNotices = run(async active => {
  if (!key || byId("unlocked").hidden || !incidentNoticePolicy?.enabled) return;
  const currentKey = key;
  const vaultId = vault.id;
  // Browser permission must be requested in the click's user activation,
  // before awaiting target storage or a service-worker installation.
  const android = Boolean(globalThis.openPassNotice);
  const permission = android ? requestAndroidIncidentPermission({ active }) :
    requestBrowserIncidentPermission();
  const granted = await permission;
  if (!active() || key !== currentKey || vault?.id !== vaultId) return;
  const output = byId("incident-notice-status");
  if (granted !== "granted") {
    output.textContent = "Notification permission was not granted. Device notices remain off.";
    return;
  }
  const target = await incidentNoticeTarget(active);
  if (!active() || !target) {
    output.textContent = "Could not identify this device. Device notices remain off.";
    return;
  }
  if (!android) {
    try {
      if (!(await installBrowserIncidentWorker())) {
        output.textContent = "Could not prepare browser notifications. Device notices remain off.";
        return;
      }
    } catch {
      if (active()) output.textContent = "Could not prepare browser notifications. Device notices remain off.";
      return;
    }
  }
  if (!active()) return;
  const current = await readOwnerBreachMonitoring(api, currentKey, vaultId, active);
  if (!active() || !current) return;
  if (!current.policy.enabled) {
    showIncidentMonitoringSettings(current.policy);
    output.textContent = "Monitoring was turned off on another device. Enable it before choosing notices.";
    return;
  }
  const policy = setBreachAlertTarget(current.policy, target, true);
  const saved = await saveOwnerBreachMonitoring(api, currentKey, vaultId, current, policy, active);
  if (!active() || !saved) return;
  showIncidentMonitoringSettings(saved.policy);
  scheduleIncidentMonitoring();
}, "Could not save this device's notice choice. Check the connection and try again.");
byId("incident-notice-on").onclick = enableIncidentNotices;

const disableIncidentNotices = run(async active => {
  if (!key || byId("unlocked").hidden) return;
  const currentKey = key;
  const vaultId = vault.id;
  const target = await incidentNoticeTarget(active);
  if (!active() || !target) return;
  const current = await readOwnerBreachMonitoring(api, currentKey, vaultId, active);
  if (!active() || !current) return;
  const policy = setBreachAlertTarget(current.policy, target, false);
  const saved = await saveOwnerBreachMonitoring(api, currentKey, vaultId, current, policy, active);
  if (!active() || !saved) return;
  showIncidentMonitoringSettings(saved.policy);
}, "Could not turn off this device's notices. Refresh history and try again.");
byId("incident-notice-off").onclick = async event => {
  incidentMonitoringController?.abort();
  if (incidentMonitoringTask) await incidentMonitoringTask;
  await disableIncidentNotices(event);
};

function renderIncidentCoverage(policy) {
  const output = byId("incident-coverage-status");
  if (!key || byId("unlocked").hidden) return;
  const message = describeBreachCoverage(policy);
  const progress = accountAuditBinding && readAccountHibpProgress(accountAuditBinding);
  output.textContent = message + " Checking the current Personal scope…" +
    accountHibpProgressMessage(progress);
  const shownKey = key;
  const shownVault = vault.id;
  const shownEpoch = epoch;
  const active = () => key === shownKey && vault?.id === shownVault &&
    epoch === shownEpoch && !byId("unlocked").hidden;
  const catalogRead = policy.lastAudit ? readHibpSnapshot() : Promise.resolve(null);
  void Promise.all([readOwnerBreachMonitoringHead(api, shownVault, active),
    catalogRead]).then(([head, snapshot]) => {
    if (!active() || !head) return;
    const catalog = snapshot && currentHibpSnapshot(snapshot);
    let coverage;
    if (!policy.lastAudit) coverage =
      " No current Personal audit exists. Run a full Personal audit to check current coverage.";
    else if (!catalog) coverage =
      " Current public catalog is unavailable. Personal coverage is pending; run a full audit while connected.";
    else if (policy.lastAudit.catalogAt !== catalog.fetchedAt) coverage =
      " The public catalog changed. Run a full Personal audit before checking other vaults.";
    else if (!policy.lastAudit.complete) coverage =
      " The latest Personal audit is incomplete. Run a full Personal audit before checking other vaults.";
    else coverage = head.current
      ? " The encrypted receipt matches the current Personal inventory and public catalog."
      : " Current Personal coverage is pending; the earlier audit is historical. Recheck while unlocked.";
    output.textContent = message + coverage +
      accountHibpProgressMessage(accountAuditBinding && readAccountHibpProgress(accountAuditBinding));
  }).catch(() => {
    if (active()) output.textContent = message +
      " Current Personal coverage could not be checked. Retry when connected." +
      accountHibpProgressMessage(accountAuditBinding && readAccountHibpProgress(accountAuditBinding));
  });
}

function saveIncidentDecision(id, decision) {
  return run(async active => {
    if (!key || byId("unlocked").hidden) return;
    const index = incidentRows.findIndex(row => row.id === id);
    if (index < 0) return;
    const updated = await decideOwnerIncidentInbox(api, key, vault.id, incidentRows[index], decision, active);
    if (!active() || !updated) return;
    incidentRows[index] = updated;
    renderIncidentHistory();
  }, "Could not update the notice. Refresh history and try again.");
}

function saveIncidentAction(id, stepId, update) {
  return run(async active => {
    if (!key || byId("unlocked").hidden) return;
    const index = incidentRows.findIndex(row => row.id === id);
    if (index < 0) return;
    const updated = await decideOwnerIncidentAction(api, key, vault.id, incidentRows[index],
      stepId, update, readEntries, active);
    if (!active() || !updated) return;
    incidentRows[index] = updated;
    renderIncidentHistory();
  }, "Could not update the response step. Refresh history and check the saved login before retrying.");
}

function saveGuidedPasswordAction(id, stepId, decision) {
  return run(async active => {
    if (!key || byId("unlocked").hidden) return;
    const index = incidentRows.findIndex(row => row.id === id);
    if (index < 0) return;
    const updated = await decideOwnerGuidedPasswordChange(api, key, vault.id,
      incidentRows[index], stepId, decision, readEntries, active);
    if (!active() || !updated) return;
    incidentRows[index] = updated;
    renderIncidentHistory();
    status(decision === "complete" ? "The password step is recorded as owner-reported." :
      decision === "unchanged" ? "The site was checked unchanged. The step is outstanding again." :
        "The guided website step is saved. Continue with the instructions in incident history.");
  }, "Could not save the guided change. Refresh incident history and the saved login before retrying. Do not submit a website change again until you know its outcome.");
}

byId("incident-refresh").onclick = loadIncidentHistory;
byId("incident-audit").onclick = run(async active => {
  if (!key || byId("unlocked").hidden) return;
  const controller = new AbortController();
  incidentAuditController = controller;
  const output = byId("incident-audit-status");
  output.textContent = "Checking the current catalog and saved login sites…";
  let latestPolicy;
  let accountRun;
  try {
    await reload(active);
    if (!active()) return;
    const before = await readOwnerBreachMonitoring(api, key, vault.id, active);
    if (!active() || !before) return;
    latestPolicy = before.policy;
    if (accountAuditBinding) {
      try {
        const directory = await api("/v1/vault-directory");
        if (!active()) return;
        accountRun = startAccountHibpProgress(accountAuditBinding,
          inventoryHibpAuditScopes(directory, vault.id), new Date().toISOString(),
          sessionStorage, before.policy.enabled ? before.version : undefined);
      } catch {
        clearAccountHibpProgress();
        output.textContent = "Checking Personal. Other authorized vaults could not be inventoried; account-wide coverage is pending.";
      }
    }
    const auditedEntries = entries;
    const result = await runManualHibpAudit({ api, key, vaultId: vault.id, entries: auditedEntries, active,
      recheck: () => readEntries(active), signal: controller.signal,
      queueExternal: before.policy.enabled && before.policy.externalAlerts });
    if (!active() || !result) return;
    const monitoring = await readOwnerBreachMonitoring(api, key, vault.id, active);
    if (!active() || !monitoring) return;
    const policy = recordBreachAudit(monitoring.policy, result);
    const savedMonitoring = await saveOwnerBreachMonitoring(api, key, vault.id, monitoring, policy,
      active, auditedEntries);
    if (!active() || !savedMonitoring) return;
    if (accountRun?.scheduledPolicyVersion && accountAuditBinding) {
      accountRun = advanceAccountHibpScheduledPolicy(accountAuditBinding,
        accountRun.startedAt, before.version, savedMonitoring.version);
    }
    const coverageHead = await readOwnerBreachMonitoringHead(api, vault.id, active);
    if (!active() || !coverageHead) return;
    if (accountRun && accountAuditBinding) {
      recordAccountHibpScope(accountAuditBinding, { kind: "personal", id: vault.id },
        coverageHead.version === savedMonitoring.version ? savedMonitoring.policy.lastAudit : null,
        coverageHead);
    }
    const rows = await readOwnerIncidentHistory(api, key, vault.id, active);
    if (!active() || !rows) return;
    incidentRows = rows;
    renderIncidentHistory();
    renderIncidentCoverage(savedMonitoring.policy);
    if (savedMonitoring.policy.enabled && savedMonitoring.policy.externalAlerts) {
      await deliverIncidentNotice(active, key, vault.id);
    }
    output.textContent = (!coverageHead.current ? "Personal scope changed after the check. Coverage is pending. " :
      result.skipped || result.held ? "Personal audit incomplete. " :
      "Full Personal audit complete. ") + result.covered +
      " eligible logins checked, " + result.skipped + " skipped, " + result.changed +
      " case updates. " + result.held + " source notices held for review. Catalog fetched " +
      result.fetchedAt + ". Covered domains: " +
      (result.coveredDomains.join(", ") || "none") +
      ". A site report does not confirm account exposure.";
    try {
      const directory = await api("/v1/vault-directory");
      if (!active()) return;
      const currentScopes = inventoryHibpAuditScopes(directory, vault.id);
      const runState = accountAuditBinding && readAccountHibpProgress(accountAuditBinding);
      const original = runState?.scopes.map(scope => `${scope.kind}:${scope.id}`).sort();
      const current = currentScopes.map(scope => `${scope.kind}:${scope.id}`).sort();
      if (runState && JSON.stringify(original) !== JSON.stringify(current)) {
        clearAccountHibpProgress();
        output.textContent += " Authorized vaults changed during the check. Restart the account-wide audit.";
      } else if (runState) {
        output.textContent += accountHibpProgressMessage(runState);
      } else {
        output.textContent += currentScopes.length > 1
          ? " Other authorized vaults could not be included; account-wide coverage is pending."
          : " The current vault directory lists no other authorized audit scopes.";
      }
    } catch (error) {
      if (!active()) return;
      if (error instanceof RequestError && error.statusCode === 401) {
        sessionEnded();
        return;
      }
      output.textContent += " Other vaults could not be checked; account-wide coverage remains unknown.";
    }
  } catch (error) {
    if (active()) output.textContent = latestPolicy
      ? describeBreachAuditFailure(latestPolicy,
        error instanceof RequestError || error?.message === "Personal login scope changed during audit"
          ? "access" : "source")
      : "Audit incomplete. No all-clear was recorded. Retry when connected.";
    throw error;
  } finally {
    if (incidentAuditController === controller) incidentAuditController = undefined;
  }
}, "Could not complete the audit. No all-clear was recorded. Check the connection and retry.");
byId("incident-account-check").onclick = run(async active => {
  const output = byId("incident-account-status");
  if (!key || byId("unlocked").hidden || !accountAuditBinding) return;
  output.textContent = "Checking current memberships and scope inventories…";
  const result = await checkAccountHibpProgress(accountAuditBinding, {
    readCatalog: () => readHibpSnapshot(),
    readDirectory: () => api("/v1/vault-directory"),
    readHead: async scope => {
      if (scope.kind === "personal") return readOwnerBreachMonitoringHead(api, scope.id, active);
      if (scope.kind === "employee") return api("/v1/employee/coveragehead", {
        method: "POST", payload: { company: scope.id, details: {} },
      });
      const prefix = scope.kind === "family" ? "/v1/household-vaults/" : "/v1/shared-vaults/";
      return api(prefix + encodeURIComponent(scope.id) + "/breach-monitoring/head");
    },
    active,
  });
  if (!active()) return;
  if (result.complete) {
    output.textContent = "Current account-wide coverage verified for all authorized scopes. Review each vault's incident history; coverage does not mean no breach. No cross-vault result was stored.";
    return;
  }
  const pending = result.pending ?? [];
  const labels = pending.slice(0, 5).map(scope => scope.kind === "employee"
    ? `Employee ${scope.id}` : `${scope.kind} ${scope.id.slice(-8)}`);
  const details = labels.length ? ` Pending: ${labels.join(", ")}${pending.length > 5 ? ", and more" : ""}.` : "";
  output.textContent = result.reason === "not-requested"
    ? "Start with Run full Personal audit, then open each authorized vault and run its audit."
    : result.reason === "directory-changed" || result.reason === "catalog-changed"
      ? "Authorized vaults or the public catalog changed. Restart the account-wide check with a new Personal audit."
      : `Account-wide coverage remains pending.${details} Open Vaults to check missing or changed scopes, then retry here.`;
}, "Could not confirm account-wide coverage. No all-clear was recorded.");
byId("incident-history-panel").addEventListener("toggle", () => {
  if (byId("incident-history-panel").open) {
    clearIncidentReviewHint();
    byId("security-review-return").hidden = true;
    void loadIncidentHistory();
  }
});

function describe(fields) {
  return fields.flatMap(([label, value]) => {
    if (!value) return [];
    const term = document.createElement("dt");
    const detail = document.createElement("dd");
    term.textContent = label;
    detail.textContent = value;
    return [term, detail];
  });
}

function checkoutKind(entry, request) {
  if (!entry?.summary || entry.archived || !request) return null;
  const { type, website } = entry.summary;
  const kind = type === "login" ? request.login?.kind : type;
  if (!kind || !request.fields[kind]?.length) return null;
  if (type === "login" && !matchesLoginOrigin(website, request.origin)) return null;
  return kind;
}

function renderCheckout() {
  const context = byId("checkout-context");
  context.hidden = !checkout;
  context.textContent = checkout ? "Page selected for openPass on " + checkout.origin : "";
  byId("login-actions").hidden = !checkout?.login;
  byId("new-site-login").hidden = checkout?.login?.kind !== "new-password";
  const kind = checkoutKind(selected, checkout);
  byId("checkout-fill").hidden = !kind;
  byId("checkout-update").hidden = !kind || selected.summary.type !== "login";
  if (kind) byId("checkout-fill").textContent = kind === "new-password"
    ? "Fill new password" : "Fill " + itemTypes[kind].label.toLowerCase();
}

function lifecycleStatus(entry) {
  if (entry.archived) return "Archived.";
  if (entry.summary) return "";
  if (!entry.trashExpiresAt) return "In trash.";
  return "In trash. Restore by " + new Date(entry.trashExpiresAt).toLocaleString() + ".";
}

function select(entry, { focus = false } = {}) {
  selected = entry;
  concealDetail();
  clearEditor();
  const summary = entry.summary;
  byId("detail").hidden = false;
  byId("item-title").textContent = summary?.title ?? "Deleted item";
  byId("item-status").textContent = lifecycleStatus(entry);
  if (summary) {
    const { label, visible } = itemTypes[summary.type];
    byId("metadata").replaceChildren(...describe([
      ["Item type", label], ...visible.map(field => [field.label, summary[field.name]]),
      ["Tags", summary.tags?.join(", ")], ["Favorite", summary.favorite ? "Yes" : ""],
    ]));
  }
  for (const id of ["metadata", "show", "edit", "remove"]) byId(id).hidden = !summary;
  byId("attachment-download").hidden = !entry.hasAttachment;
  byId("archive-item").hidden = !summary || Boolean(entry.archived);

  byId("restore-item").hidden = Boolean(summary && !entry.archived);
  itemLinkControls.show(entry);
  walletPasskeyControls.show(entry);
  byId("iphone-autofill").hidden = !autoFillAllowed.iphone || !iphoneAutoFillOrigin(entry);
  byId("android-autofill").hidden = !autoFillAllowed.android || !transferableLogin(entry);
  renderCheckout();
  renderList();
  if (focus) byId("item-title").focus();
}

const fieldId = name => "item-field-" + name;

function editorField(field, value = "", keepCurrentPassword = false) {
  const label = document.createElement("label");
  const input = createItemControl(field);
  input.id = fieldId(field.name);
  input.required = Boolean(field.required && !keepCurrentPassword);
  input.autocomplete = field.name === "password" ? "new-password" : "off";
  input.value = value || field.defaultValue || "";
  if (keepCurrentPassword) input.placeholder = "Leave blank to keep current password";
  label.append(field.label, input);
  return label;
}


let generatorRules;

function configureGenerator(rules) {
  generatorRules = rules;
  const length = Math.max(minimumGeneratedLength, rules?.min ?? minimumGeneratedLength,
    Math.min(24, rules?.max ?? maximumGeneratedLength));
  byId("password-length").value = String(Math.min(length, maximumGeneratedLength));
}

function renderEditorFields(type, entry) {
  byId("password-generator").hidden = type !== "login";
  const { visible, protected: protectedFields } = itemTypes[type];
  byId("visible-editor").replaceChildren(...visible.map(field => editorField(field, entry?.summary[field.name])));
  const deferProtected = Boolean(entry && type !== "login");
  byId("protected-editor").replaceChildren(
    ...(deferProtected ? [] : protectedFields.map(field => editorField(field, "", Boolean(entry)))),
  );
  byId("load-edit-fields").hidden = !deferProtected;
}

function edit(entry) {
  concealDetail();
  clearEditor();
  editing = entry;
  const type = entry?.summary.type ?? "login";
  byId("editor-title").textContent = entry ? "Edit " + itemTypes[type].label.toLowerCase() : "New item";
  byId("item-type").value = type;
  byId("item-type-label").hidden = Boolean(entry);
  byId("item-type").disabled = Boolean(entry);
  byId("title").value = entry?.summary.title ?? "";
  byId("item-tags").value = entry?.summary.tags?.join(", ") ?? "";
  byId("item-favorite").checked = entry?.summary.favorite ?? false;
  renderEditorFields(type, entry);
  renderAttachmentEditor(type, entry);
  byId("item-form").hidden = false;
  byId(entry ? "title" : "item-type").focus();
}

function renderAttachmentEditor(type, entry) {
  const existing = entry?.hasAttachment === true;
  const required = type === "document";
  byId("attachment").required = required && !existing;
  byId("remove-attachment-label").hidden = required || !existing;
  byId("attachment-help").textContent = existing
    ? "Choose a file up to 1 MiB to replace the current attachment."
    : "Choose one file up to 1 MiB.";
}

const attachmentPath = (id, version) => itemPath(id) + "/attachment/" + version;

async function readRevisionAttachment(active, id, version) {
  const sealed = await api(attachmentPath(id, version));
  if (!active()) return;
  return openAttachment(key, vault.id, id, version, sealed);
}

async function sealRevisionAttachment(active, id, version, source) {
  const local = source instanceof File;
  if (local && source.size > attachmentFileLimit) throw new AttachmentError("Choose a file up to 1 MiB.");
  const file = local
    ? { name: source.name, data: new Uint8Array(await source.arrayBuffer()) }
    : await readRevisionAttachment(active, id, source.version);
  if (!file) return;
  try {
    if (active()) return await sealAttachment(key, vault.id, id, version, file);
  } finally {
    file.data.fill(0);
  }
}

function autoFillPermissions(session) {
  return {
    iphone: session.iphoneAutoFillAvailable === true,
    android: session.androidAutoFillAvailable === true,
  };
}

function transferableLogin(entry) {
  return entry?.summary?.type === "login" && !entry.archived && Boolean(entry.envelope);
}

function iphoneAutoFillOrigin(entry) {
  if (!transferableLogin(entry)) return;
  try {
    const url = new URL(entry.summary.website);
    const labels = url.hostname.split(".");
    if (url.protocol === "https:" && !url.username && !url.password && url.port !== "0" &&
        url.hostname.length <= 253 && labels.length > 1 &&
        labels.every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/u.test(label))) return url.origin;
  } catch {
    return;
  }
}

async function exportAutoFill(active, entry, platform, encrypt) {
  const available = () => active() && selected === entry && !document.hidden;
  const iphone = platform === "iphone";
  const label = iphone ? "iPhone AutoFill" : "Android Autofill";
  if (!available()) return;

  async function currentRevision() {
    const session = await api("/v1/session");
    if (!available()) return;
    if (session.csrf !== csrf) {
      sessionEnded();
      return;
    }
    autoFillAllowed[platform] = autoFillPermissions(session)[platform];
    if (!autoFillAllowed[platform]) {
      byId(platform + "-autofill").hidden = true;
      status("This account cannot create " + label + " copies.");
      return;
    }
    const rows = await api(itemPath());
    if (!available()) return;
    const current = rows.find(row => row.id === entry.id);
    if (!current?.envelope || current.archived || current.version !== entry.version) {
      status("This login changed. Refresh the vault and select the active login again.");
      return;
    }
    return current;
  }

  const current = await currentRevision();
  if (!current || !available()) return;
  const { password } = await openItemSecret(key, vault.id, entry.id, current, "login");
  if (!available()) return;
  if (!password) {
    status("This login needs a saved password before you can use it with " + label + ".");
    return;
  }
  const copy = await encrypt(password);
  // Encryption can outlive the session, export permission or selected revision.
  if (!available()) return;
  const confirmed = await currentRevision();
  if (!confirmed || !available()) return;
  downloadFile(JSON.stringify(copy), "application/json", "openpass-" + platform + "-autofill.json");
  status("Encrypted login downloaded. Import it in the openPass " + (iphone ? "iPhone" : "Android") + " app.");
}

byId("iphone-autofill-form").onsubmit = run(async active => {
  const entry = selected;
  const origin = iphoneAutoFillOrigin(entry);
  const input = byId("iphone-autofill-passphrase");
  const passphrase = input.value;
  input.value = "";
  if (!key || !origin || !autoFillAllowed.iphone) return;
  await exportAutoFill(active, entry, "iphone", password =>
    createIPhoneAutoFillCopy(passphrase, { origin, username: entry.summary.username, password }));
}, "Could not download the encrypted login.");

byId("android-autofill-form").onsubmit = run(async active => {
  const entry = selected;
  const packageName = byId("android-autofill-package").value.trim();
  const signerSha256 = byId("android-autofill-signer").value.trim().replaceAll(":", "").toLowerCase();
  const input = byId("android-autofill-passphrase");
  const passphrase = input.value;
  input.value = "";
  if (!key || !autoFillAllowed.android || !transferableLogin(entry) || !active() || document.hidden) return;
  if (!isAndroidAutoFillTarget(packageName, signerSha256)) {
    status("Enter a valid Android package name and SHA-256 signing certificate fingerprint.");
    return;
  }
  await exportAutoFill(active, entry, "android", password => createAndroidAutoFillCopy(passphrase, {
    packageName, signerSha256, revision: entry.version, username: entry.summary.username ?? "", password,
  }));
}, "Could not download the encrypted Android login.");

async function downloadRevisionAttachment(active, id, version) {
  const file = await readRevisionAttachment(active, id, version);
  if (!file) return;
  try {
    if (!active()) return;
    downloadFile(file.data, "application/octet-stream", file.name);
  } finally {
    file.data.fill(0);
  }
}

async function write(active, id, expectedVersion, record, attachmentSource) {
  const version = expectedVersion + 1;
  const sealed = record && await sealItem(key, vault.id, id, version, record);
  if (!active()) return;
  const attachment = attachmentSource && await sealRevisionAttachment(active, id, version, attachmentSource);
  if (!active()) return;
  const envelope = attachment ? { ...sealed, attachment } : sealed;
  await api(itemPath(id), { method: "PUT", payload: { expectedVersion, envelope } });
  if (!active()) return true;
  await reload(active);
  if (active()) {
    const entry = entries.find(candidate => candidate.id === id);
    if (entry) select(entry, { focus: true });
    else byId("search").focus();
    renderIncidentHistory();
    status("Vault updated.");
  }
  return true;
}

function lockWithMessage(message, { restoreFocus = true, ...options } = {}) {
  lock(options);
  checkout = undefined;
  clearCheckout();
  renderCheckout();
  status(message);
  const lockedFocus = directoryFirst ? "choose-vault" : deviceAccess ? "unlock-heading" : "passphrase";
  if (restoreFocus) byId(vault ? lockedFocus : "create-personal").focus();
}

byId("lock").onclick = () => lockWithMessage("Vault locked.", { keepVerification: true });
const openSession = installSignOut({
  channel: vaultChanges,
  request: () => api("/v1/sign-out", { method: "POST" }),
  clear: signedOut,
  sessionProof: () => csrf,
});
window.addEventListener("pagehide", () => lock({ leaving: true }));
document.addEventListener("visibilitychange", () => {
  if (document.hidden) home.clear();
  else if (sessionReady) refreshHome();
});
window.addEventListener("online", observeTravel);
window.addEventListener("online", () => {
  if (key && !byId("unlocked").hidden) scheduleIncidentMonitoring();
});
window.addEventListener("pageshow", event => { if (event.persisted) observeTravel(); });
byId("search").oninput = renderList;
byId("tag-filter").onchange = renderList;
byId("view-filter").onchange = () => {
  renderTags();
  renderList();
};
byId("clear-filters").onclick = () => {
  renderCollections();
  applyFilters({ query: "", tag: "", mode: "items" });
};
byId("collection").onchange = () => {
  const name = byId("collection").value;
  const saved = collections.find(collection => collection.name === name);
  renderCollections(name);
  if (saved) applyFilters(saved);
};
byId("collection-form").onsubmit = run(async active => {
  const original = byId("collection").value;
  const name = byId("collection-name").value.trim().normalize("NFC");
  const filters = currentFilters();
  const collection = { ...filters, tag: filters.mode === "trash" ? "" : filters.tag, name };
  const next = original
    ? collections.map(saved => saved.name === original ? collection : saved)
    : [...collections, collection];
  await saveCollections(active, next, name);
  if (active()) status("Collection saved.");
}, "Could not save this collection.");
byId("delete-collection").onclick = run(async active => {
  const name = byId("collection").value;
  if (!name || !window.confirm("Delete this saved collection?")) return;
  await saveCollections(active, collections.filter(saved => saved.name !== name), "");
  if (active()) status("Collection deleted.");
}, "Could not delete this collection.");

byId("add").onclick = () => { if (!busy) edit(); };

function prepareSiteLogin(origin) {
  edit();
  byId("title").value = new URL(origin).hostname;
  byId(fieldId("website")).value = origin;
}

byId("new-site-login").onclick = () => {
  if (busy || !key || checkout?.login?.kind !== "new-password") return;
  prepareSiteLogin(checkout.origin);
  configureGenerator(checkout.login.rules);
};

byId("generate-password").onclick = () => {
  if (busy || !key || byId("item-type").value !== "login") return;
  const input = byId("password-length").value;
  const min = Math.max(minimumGeneratedLength, generatorRules?.min ?? minimumGeneratedLength);
  const max = Math.min(maximumGeneratedLength, generatorRules?.max ?? maximumGeneratedLength);
  if (min > max) {
    status("The page requires a length outside the generator's range. Enter a page-compatible password.");
    return;
  }
  const length = Number(input);
  if (!/^\d+$/.test(input) || length < min || length > max) {
    status("Choose a password length from " + min + " to " + max + ".");
    return;
  }
  const password = byId(fieldId("password"));
  if (!password || (password.value && !window.confirm("Replace the password in this editor?"))) return;
  password.value = generatePassword(length, byId("password-symbols").checked);
  status("Password generated. Save the item to keep it.");
};
byId("edit").onclick = () => { if (!busy && selected?.envelope) edit(selected); };
byId("cancel").onclick = () => {
  if (busy) return;
  clearEditor();
  if (selected) select(selected, { focus: true });
  else byId("add").focus();
};

async function unlockOrCreateVault(active, passphrase, confirmation) {
  const prepare = deviceAccess && globalThis.openPassDevice && globalThis.openPassAccount
    ? preparePersonalUnlock : undefined;
  if (vault) {
    try {
      return await unlockKey(vault.id, vault.key, passphrase, prepare);
    } catch {
      if (active()) showUnlockError("passphrase", "Could not unlock the vault. Check your vault passphrase and try again.");
      return;
    }
  }
  if (passphrase.length < 16) {
    showUnlockError("passphrase", "Use a vault passphrase of at least 16 characters.");
    return;
  }
  if (passphrase !== confirmation) {
    byId("passphrase").value = passphrase;
    showUnlockError("confirmation", "Enter the same passphrase in both fields.");
    return;
  }
  const id = crypto.randomUUID();
  const { key: created, ...wrapped } = await createKey(id, passphrase, prepare);
  if (!active()) return;

  const rotation = await enrollVaultRotation(created, id);
  if (!active()) return;
  await api("/v1/vault", { method: "PUT", payload: { id, ...wrapped, rotation } });
  if (!active()) return;
  vault = { id, key: { ...wrapped, rotation: { ...rotation, generation: 1 } } };
  configureUnlock();
  return created;
}

byId("unlock-form").onsubmit = run(async active => {
  if (byId("personal-entry").hidden || travelClosed || !csrf) return;
  const passphrase = byId("passphrase").value;
  const confirmation = byId("confirmation").value;
  byId("unlock-form").reset();
  clearUnlockFeedback();
  const latest = await api("/v1/vault");
  if (!active()) return;
  if ((latest !== null && !latest?.id) || latest?.id !== vault?.id) {
    status("The vault changed. Reload the page before continuing.");
    return;
  }
  vault = latest;
  configureUnlock();
  const unlocked = await unlockOrCreateVault(active, passphrase, confirmation);
  if (!active() || !unlocked) return;
  await showUnlocked(active, unlocked);
}, "Could not open the vault. Try again.");

async function showUnlocked(active, unlocked, device) {
  if (!active()) return;
  // Passphrase unlock already reads the latest metadata. A device can still
  // open the renewed grant after the commit response was lost or interrupted.
  if (device && kitUpdateUnconfirmed) {
    const latest = await api("/v1/vault");
    if (!active()) return;
    if (latest?.id !== vault.id || latest.key.rotation?.x !== vault.key.rotation.x ||
        latest.key.rotation?.y !== vault.key.rotation.y) throw new Error("Vault changed");
    vault = latest;
    configureUnlock();
  }
  key = unlocked;
  try {
    const [snapshots, saved] = await Promise.all([readEntries(active), readCollections(active)]);
    if (active()) await devices.opened(active, device);
    if (!active()) return;
    entries = snapshots;
    collections = saved.saved;
    collectionsVersion = saved.version;
    renderCollections();
    renderTags();
    renderList();
  } catch (error) {
    if (active()) {
      clearPersonalUnlock(key);
      key = undefined;
      devices.configure(deviceAccess);
    }
    throw error;
  }
  if (!active()) return;
  byId("locked").hidden = true;
  byId("unlocked").hidden = false;
  byId("vault-key-settings").hidden = !vault.key.rotation;
  renderKitSettings();
  showCurrentVault(true);
  autoLock.start();
  extensionUnlock = crypto.randomUUID();
  announceExtensionState();
  // In Android WebView an editable focus reopens the keyboard and hides the lock control.
  if (!checkout && globalThis.openPassDevice) {
    byId("choose-vault").focus();
    window.scrollTo(0, 0);
  } else {
    byId(checkout ? "checkout-context" : "search").focus();
  }
  await resumeKitActivation(active);
  if (active() && kitUpdateUnconfirmed) {
    kitUpdateUnconfirmed = false;
    byId("kit-settings").open = true;
    status(hasRecoveryKit(vault)
      ? "Check the active kit ID against your saved copies. Keep both until you find a match."
      : "No emergency kit is active. Generate a new kit to set up recovery.");
  }
  if (active()) scheduleIncidentMonitoring();
}


vaultChanges?.addEventListener("message", event => {
  if (event.data?.type === "travel") {
    if (event.data.vaultId === vault?.id) closeForTravel();
    observeTravel();
  } else if (event.data === "rotation" && key) {
    lockWithMessage("Vault passphrase changed. Unlock again to continue.");
  }
});

byId("rotation-form").onsubmit = run(async active => {
  if (!key || !vault?.key?.rotation) return;
  const current = byId("rotation-current").value;
  const next = byId("rotation-next").value;
  const confirmed = byId("rotation-confirmation").value;
  if (next.length < 16 || current === next) {
    status("Choose a different passphrase of at least 16 characters.");
    byId("rotation-next").focus();
    return;
  }
  if (next !== confirmed) {
    status("Enter the same new passphrase in both fields.");
    byId("rotation-confirmation").focus();
    return;
  }
  byId("rotation-form").reset();
  const id = vault.id;
  const latest = await api("/v1/vault");
  if (!active()) return;
  if (latest?.id !== id || !latest.key.rotation) {
    lockWithMessage("Vault access changed. Unlock again before changing the passphrase.");
    return;
  }
  let replacement;
  try {
    replacement = await prepareVaultRotation(id, latest.key, current, next);
  } catch {
    if (active()) {
      status("Could not verify the current vault passphrase or rotation key.");
      byId("rotation-current").focus();
    }
    return;
  }
  if (!active()) return;
  await disableOfflineUnlock();
  if (!active()) return;
  await publishVaultRotation(active, id, replacement);
}, "Could not change the vault passphrase.");

async function publishVaultRotation(active, id, replacement) {
  let updated;
  try {
    updated = await api("/v1/vault/" + id + "/key", { method: "PUT", payload: replacement });
  } catch (error) {
    if (error instanceof RequestError && error.statusCode === 401) throw error;
    if (active()) lockWithMessage("The passphrase change could not be confirmed. Unlock again to check the current passphrase.");
    return;
  }
  // A lock or tab change during the request still leaves other open views needing a fresh unlock.
  vaultChanges?.postMessage("rotation");
  if (active()) {
    vault = updated;
    lockWithMessage("Vault passphrase changed. Unlock with your new passphrase.");
  }
}

function renderKitWizard() {
  const available = Boolean(pendingKit);
  const haveCode = Boolean(pendingKit?.code);
  const accessed = Boolean(pendingKit?.accessed);
  const enrolled = hasRecoveryKit(vault);
  const confirmation = byId("kit-confirm-saved");
  const step = accessed ? "activate" : available ? "save" : "generate";

  for (const name of ["generate", "save", "activate"]) {
    const heading = byId("kit-step-" + name);
    if (name === step) heading.setAttribute("aria-current", "step");
    else heading.removeAttribute("aria-current");
  }
  byId("kit-steps").hidden = enrolled && !replacingKit && !available;
  byId("kit-form").hidden = available;
  byId("kit-phone-choice").hidden = available;
  byId("kit-renewal").hidden = !pendingKit?.request.phone;
  byId("kit-generated").hidden = !available;
  const proposed = byId("kit-proposed-id");
  proposed.hidden = !available;
  proposed.textContent = available ? "New kit ID: " + pendingKit.id + ". Save this ID with your code." : "";
  byId("kit-save-options").hidden = !haveCode;
  byId("kit-saved-copy").hidden = !available || haveCode;
  byId("kit-activation").hidden = !available;
  confirmation.disabled = !accessed;
  byId("kit-activate").disabled = !accessed || !confirmation.checked;
  byId("kit-cancel").hidden = !available && !replacingKit;
  byId("kit-replace").hidden = !enrolled || available || replacingKit;
  byId("kit-retire").hidden = !enrolled || available || replacingKit;
}

function clearPendingKit() {
  clearTimeout(kitExpiryTimer);
  pendingKit = undefined;
  byId("kit-feedback").hidden = true;
  byId("kit-feedback").textContent = "";
  byId("kit-confirm-saved").checked = false;
  byId("kit-code").value = "";
  byId("kit-code-panel").hidden = true;
  byId("kit-view").setAttribute("aria-expanded", "false");
  byId("kit-view").textContent = "View recovery code";
  renderKitWizard();
}

function discardPendingKit() {
  clearPendingKit();
  try {
    sessionStorage.removeItem(savedKitActivationKey);
  } catch {
    // A browser can disable session storage.
  }
}

function recordKitAccess() {
  pendingKit.accessed = true;
  try {
    sessionStorage.setItem(savedKitActivationKey, JSON.stringify(pendingKit.sealed));
  } catch {
    // The kit can still be activated before leaving this page.
  }
  renderKitWizard();
}

function kitDeadline(request, expires) {
  return request.phone ? Math.min(expires, request.phone.renewal.expires) : expires;
}

function kitExpired(request, expires) {
  const deadline = kitDeadline(request, expires);
  if (Number.isFinite(deadline) && Date.now() < deadline) return false;
  const panel = byId("kit-settings");
  const moveFocus = panel.contains(document.activeElement);
  discardPendingKit();
  const message = "Kit setup expired. Generate a new emergency kit.";
  if (panel.open) {
    byId("kit-feedback").hidden = false;
    byId("kit-feedback").textContent = message;
    if (moveFocus) panel.querySelector("summary").focus();
  } else status(message);
  return true;
}

// Activity can keep Personal unlocked past the confirmation deadline.
function displayPendingKit(kit) {
  const { request, expires } = kit;
  if (kitExpired(request, expires)) return false;
  // An idle lock clears the wizard state, including whether this is a replacement.
  replacingKit = hasRecoveryKit(vault);
  pendingKit = kit;
  clearTimeout(kitExpiryTimer);
  kitExpiryTimer = setTimeout(() => {
    if (pendingKit === kit && autoLock.check()) displayPendingKit(kit);
  }, Math.max(1, kitDeadline(request, expires) - Date.now()));
  renderKitWizard();
  return true;
}

function canSaveKit() {
  // A suspended page may process a tap before the overdue timer runs.
  return key && !busy && pendingKit?.code && !kitExpired(pendingKit.request, pendingKit.expires);
}

async function resumeKitActivation(active) {
  try {
    const saved = sessionStorage.getItem(savedKitActivationKey);
    if (!saved) return;
    const { request, expires } = await openSavedKitActivation(key, vault, JSON.parse(saved));
    const id = await recoveryKitId(request.kit);
    if (!active() || !displayPendingKit({ request, id, expires, accessed: true })) return;
    byId("kit-settings").open = true;
    byId("kit-confirm-saved").focus();
    status("Confirm you saved the emergency kit to activate it.");
  } catch {
    if (active()) discardPendingKit();
  }
}

function renderKitSettings() {
  const enrolled = hasRecoveryKit(vault);
  byId("kit-settings").hidden = !vault?.key.rotation;
  const label = byId("kit-active-id");
  label.hidden = !enrolled;
  label.textContent = "";
  if (enrolled) label.textContent = vault.recoveryKitId
    ? "Active kit ID: " + vault.recoveryKitId
    : "Kit ID unavailable. Keep your saved copies until you can confirm the active ID.";
  byId("kit-badge").dataset.active = String(enrolled);
  byId("kit-badge").textContent = enrolled ? "Active" : "Not set up";
  byId("kit-status").textContent = enrolled ? "An emergency kit is active." : "Set up recovery in case you forget your vault passphrase.";
  renderKitWizard();
}

function kitFeedback(message) {
  byId("kit-feedback").hidden = false;
  byId("kit-feedback").textContent = message;
  status(message);
}

byId("kit-phone").onclick = run(active => generateKit(active, true), "Could not start phone verification.");
byId("kit-form").onsubmit = run(active => generateKit(active, false), "Could not generate an emergency kit.");

async function generateKit(active, usePhone) {
  if (!key || !vault?.key.rotation) return;
  discardPendingKit();
  const passphrase = usePhone ? undefined : byId("kit-passphrase").value;
  byId("kit-form").reset();
  const id = vault.id;
  const latest = await api("/v1/vault");
  if (!active()) return;
  if (latest?.id !== id || !latest.key.rotation) {
    lockWithMessage("Vault access changed. Unlock again to set up a kit.");
    return;
  }
  try {
    const prepared = usePhone ? await devices.preparePhoneKit(active, latest)
      : await prepareRecoveryKit(id, latest.key, passphrase);
    if (!active()) return;
    const expires = (prepared.requestedAt ?? Date.now()) + savedKitActivationMs;
    const kitId = await recoveryKitId(prepared.request.kit);
    const sealed = await sealSavedKitActivation(key, prepared.request, expires);
    if (!active() || !displayPendingKit({ ...prepared, id: kitId, expires, sealed })) return;
    byId("kit-view").focus();
  } catch {
    if (!active()) return;
    if (usePhone) kitFeedback("Phone confirmation incomplete. No kit was activated. Try again or use your passphrase.");
    else showUnlockError("kit-passphrase", "Could not verify the vault passphrase to generate the emergency kit.");
  }
}

byId("kit-view").onclick = () => {
  if (!canSaveKit()) return;
  const panel = byId("kit-code-panel");
  const reveal = panel.hidden;
  panel.hidden = !reveal;
  byId("kit-view").setAttribute("aria-expanded", String(reveal));
  byId("kit-view").textContent = reveal ? "Hide recovery code" : "View recovery code";
  byId("kit-code").value = reveal ? pendingKit.code : "";
  if (reveal) {
    recordKitAccess();
    byId("kit-code").focus();
  }
};

byId("kit-copy").onclick = async () => {
  if (!canSaveKit() || byId("kit-code-panel").hidden) return;
  const started = epoch;
  try {
    await navigator.clipboard.writeText(pendingKit.code);
    if (epoch === started) status("Recovery code copied.");
  } catch {
    if (epoch !== started || byId("kit-code-panel").hidden) return;
    byId("kit-code").select();
    status("Copy the selected recovery code.");
  }
};

byId("kit-download").onclick = () => {
  if (!canSaveKit()) return;
  const instructions = [
    "openPass Emergency Kit", "Vault site: " + location.origin, "Vault ID: " + vault.id,
    "Kit ID: " + pendingKit.id, "Recovery code: " + pendingKit.code, "",
    "Compare this ID with the active kit ID in Emergency kit after activation.",
    "Keep this file private and separate from your vault.",
    "Sign in to the same openPass account, choose Forgot your vault passphrase, and enter the recovery code.",
    "Recovery uses this kit once. Activate a new kit after you regain access.", "",
  ];
  recordKitAccess();
  byId("kit-confirm-saved").focus();
  downloadFile(instructions.join("\n"), "text/plain;charset=utf-8", "openpass-emergency-kit.txt");
};

byId("kit-confirm-saved").onchange = () => {
  if (pendingKit && !kitExpired(pendingKit.request, pendingKit.expires)) renderKitWizard();
};

byId("kit-cancel").onclick = () => {
  if (busy) return;
  replacingKit = false;
  byId("kit-form").reset();
  discardPendingKit();
  byId(hasRecoveryKit(vault) ? "kit-replace" : "kit-passphrase").focus();
};

byId("kit-replace").onclick = () => {
  if (!key || busy) return;
  replacingKit = true;
  renderKitWizard();
  byId("kit-passphrase").focus();
};

async function submitKitActivation(active, request, renewal) {
  // A lost reply can mean either copy is current. Never replay this request.
  discardPendingKit();
  kitUpdateUnconfirmed = true;
  try {
    const updated = renewal
      ? await api("/v1/trusted-devices/kit_activate", { method: "POST",
        payload: { ...renewal, kit: request.kit, kitSignature: request.signature } })
      : await api("/v1/vault/recovery-kit", { method: "PUT", payload: request });
    if (active()) kitUpdateUnconfirmed = false;
    return updated;
  } catch (error) {
    if (!active()) return;
    if (error instanceof RequestError && [401, 423].includes(error.statusCode)) throw error;
    lockWithMessage("Could not confirm activation. Keep both copies. Open Personal and check Emergency kit. Compare the active kit ID with your saved copy before trying again.");
  }
}

async function saveRecoveryKit(active, request, message) {
  if (request.phone) return activatePhoneKit(active, request);
  const updated = request.kit ? await submitKitActivation(active, request)
    : await api("/v1/vault/recovery-kit", { method: "PUT", payload: request });
  if (!updated || !active()) return false;
  vault = updated;
  if (deviceAccess) {
    configureUnlock();
    lockWithMessage(message + " Unlock again to enroll trusted devices.");
    return true;
  }
  configureUnlock();
  renderKitSettings();
  status(message);
  return true;
}

async function activatePhoneKit(active, request) {
  let renewal;
  try {
    renewal = await devices.confirmPhoneKit(active, vault, request.phone);
  } catch {
    if (active() && pendingKit?.request === request && !kitExpired(request, pendingKit.expires)) {
      byId("kit-confirm-saved").checked = false;
      renderKitWizard();
      kitFeedback("Activation cancelled or phone access unavailable. Confirm your saved copy to retry.");
      byId("kit-feedback").scrollIntoView({ block: "nearest" });
      byId("kit-confirm-saved").focus();
    }
    return false;
  }
  if (!active() || pendingKit?.request !== request || !byId("kit-confirm-saved").checked) return false;
  if (kitExpired(request, pendingKit.expires)) return false;
  const updated = await submitKitActivation(active, request, renewal);
  if (!updated) return false;
  vaultChanges?.postMessage("rotation");
  if (!active()) return false;
  vault = updated;
  configureUnlock();
  lockWithMessage("Emergency kit active. Verify this phone again to unlock Personal, or use your existing passphrase.");
  return true;
}

byId("kit-activate").onclick = run(async active => {
  if (!key || !pendingKit?.accessed || !byId("kit-confirm-saved").checked) return;
  const { request, expires } = pendingKit;
  if (kitExpired(request, expires)) return;
  if (await saveRecoveryKit(active, request, "Emergency kit active. Keep the saved copy somewhere safe.")) {
    replacingKit = false;
    discardPendingKit();
    if (active()) byId("kit-replace").focus();
  }
}, "Could not confirm kit activation. Lock and unlock to check which kit is active.");

byId("kit-retire").onclick = run(async active => {
  if (!key || !hasRecoveryKit(vault) || !confirm("Retire this emergency kit? Its code will stop working.")) return;
  discardPendingKit();
  const request = await prepareRecoveryKitRetirement(vault.id, vault.key, key);
  if (active() && await saveRecoveryKit(active, request, "Emergency kit retired.")) byId("kit-passphrase").focus();
}, "Could not retire the kit. Lock and unlock to check its status.");

async function publishVaultRecovery(active, replacement) {
  let updated;
  try {
    updated = await api("/v1/vault/recover", { method: "POST", payload: replacement });
  } catch (error) {
    if (error instanceof RequestError && error.statusCode === 401) throw error;
    if (active()) lockWithMessage("Recovery could not be confirmed. Try unlocking with the new passphrase before retrying.");
    return;
  }
  vaultChanges?.postMessage("rotation");
  void disableOfflineUnlock().catch(() => {});
  if (active()) {
    vault = updated;
    configureUnlock();
    lockWithMessage("Vault recovered. Unlock with your new passphrase.", { restoreFocus: false });
    // My vaults hides the passphrase until the owner selects Personal.
    focusUnlockFeedback(byId(directoryFirst ? "choose-vault" : "passphrase"));
  }
}

async function readRecoveryRequest(active, code, next) {
  const latest = await api("/v1/vault");
  if (!active()) return;
  if (latest?.id !== vault?.id || !hasRecoveryKit(latest)) {
    vault = latest;
    configureUnlock();
    lockWithMessage("No active emergency kit is available for this vault.");
    return;
  }
  await recoveryControls.refresh(active);
  if (!active()) return;
  if (!recoveryControls.canRecover(latest)) {
    status("Current recovery approval is required. Check recovery status.");
    return;
  }
  const approval = recoveryControls.approvedId(latest.key);
  const material = approval
    ? await api("/v1/recovery-requests/material", { method: "POST", payload: { id: approval } })
    : latest;
  if (!active()) return;
  if (material.id !== latest.id || material.key.rotation.generation !== latest.key.rotation.generation) {
    status("The vault changed. Check recovery status again.");
    return;
  }
  try {
    return await prepareVaultRecovery(latest.id, material.key, code, next, approval);
  } catch {
    if (active()) showUnlockError("recovery-code", "Could not open the kit. Check the code and try again.");
  }
}

byId("recovery-form").onsubmit = run(async active => {
  const code = byId("recovery-code").value;
  const next = byId("recovery-next").value;
  if (next.length < 16) {
    status("Use a new vault passphrase of at least 16 characters.");
    byId("recovery-next").focus();
    return;
  }
  if (next !== byId("recovery-confirmation").value) {
    status("Enter the same new passphrase in both fields.");
    byId("recovery-confirmation").focus();
    return;
  }
  byId("recovery-form").reset();
  const replacement = await readRecoveryRequest(active, code, next);
  if (replacement && active()) await publishVaultRecovery(active, replacement);
}, "Could not recover the vault.");

byId("item-type").onchange = () => {
  const type = byId("item-type").value;
  configureGenerator();
  renderEditorFields(type);
  renderAttachmentEditor(type);
};
byId("attachment").onchange = () => {
  if (byId("attachment").files.length) byId("remove-attachment").checked = false;
};
byId("remove-attachment").onchange = () => {
  if (byId("remove-attachment").checked) byId("attachment").value = "";
};
byId("load-edit-fields").onclick = run(async active => {
  const type = editing.summary.type;
  const secret = await openItemSecret(key, vault.id, editing.id, editing, type);
  if (!active()) return;
  const fields = itemTypes[type].protected;
  byId("protected-editor").replaceChildren(...fields.map(field => editorField(field, secret[field.name])));
  byId("load-edit-fields").hidden = true;
  byId(fieldId(fields[0].name)).focus();
}, "Could not open the protected fields for editing.");

byId("item-form").onsubmit = run(async active => {
  const title = byId("title").value.trim();
  if (!title) {
    status("Enter an item title.");
    return;
  }
  const type = byId("item-type").value;
  const { visible, protected: protectedFields } = itemTypes[type];
  const tags = tagsFromInput(byId("item-tags").value);
  const favorite = byId("item-favorite").checked;
  const summary = { type, title, ...(tags.length && { tags }), ...(favorite && { favorite }) };
  for (const { name, optional } of visible) {
    const value = byId(fieldId(name)).value.trim();
    if (value || !optional) summary[name] = value;
  }

  const id = editing?.id ?? crypto.randomUUID();
  const version = editing?.version ?? 0;
  const firstField = byId(fieldId(protectedFields[0].name));
  const keepProtected = !firstField || (type === "login" && !firstField.value && editing);
  const secret = keepProtected
    ? await openItemSecret(key, vault.id, id, editing, type)
    : Object.fromEntries(protectedFields.map(({ name }) => [name, byId(fieldId(name)).value]));
  if (!active()) return;
  const chosen = byId("attachment").files[0];
  const retain = editing?.hasAttachment && !byId("remove-attachment").checked;
  const attachmentSource = chosen ?? (retain ? editing : undefined);
  if (type === "document" && !attachmentSource) throw new AttachmentError("Choose a file for this document.");
  await write(active, id, version, { summary, secret }, attachmentSource);
}, "Could not save this item.");


async function displayOneTimeCode(output, generate) {
  const term = document.createElement("dt");
  term.textContent = "One-time code";
  const detail = document.createElement("dd");
  const code = document.createElement("code");
  code.id = "current-otp";
  const countdown = document.createElement("span");
  countdown.id = "otp-countdown";
  detail.replaceChildren(code, countdown);
  output.replaceChildren(term, detail);

  let current;
  let timer;
  let visible = true;
  stopTotp = () => {
    visible = false;
    clearTimeout(timer);
  };

  function refreshFailed() {
    if (!visible) return;
    hideProtected();
    status("Could not update the one-time code.");
  }

  async function refresh() {
    if (!visible) return;
    const now = Date.now();
    if (!current || now < current.startsAt || now >= current.expiresAt) {
      code.textContent = "";
      countdown.textContent = "";
      current = await generate(now);
      if (!visible) return;
    }
    const renderedAt = Date.now();
    const valid = renderedAt >= current.startsAt && renderedAt < current.expiresAt;
    if (valid) {
      const seconds = Math.ceil((current.expiresAt - renderedAt) / 1000);
      code.textContent = current.code;
      countdown.textContent = "Expires in " + seconds + "s";
    } else {
      code.textContent = "";
      countdown.textContent = "";
    }
    timer = setTimeout(() => { void refresh().catch(refreshFailed); }, valid ? 1000 - (renderedAt % 1000) : 1);
  }

  try {
    await refresh();
  } catch (error) {
    if (visible) hideProtected();
    throw error;
  }
}

byId("show").onclick = run(async active => {
  const output = byId("protected-fields");
  if (!output.hidden) return hideProtected();
  if (!selected?.envelope) return;
  const type = selected.summary.type;
  const secret = await openItemSecret(key, vault.id, selected.id, selected, type);
  if (!active()) return;
  if (type === "one-time-code") {
    const generate = await createTotp(secret);
    if (!active()) return;
    await displayOneTimeCode(output, generate);
  } else {
    const fields = itemTypes[type].protected;
    output.replaceChildren(...describe(fields.map(field => [field.label, secret[field.name] || "Not set"])));
  }
  if (!active()) return;
  output.hidden = false;
  setRevealButton(true);
}, "Could not reveal the protected fields.");

byId("remove").onclick = run(async active => {
  if (selected?.envelope && window.confirm("Move this item to trash? It can be restored for 30 days.")) {
    await write(active, selected.id, selected.version, null);
  }
}, "Could not move this item to trash.");

function consumeCheckout() {
  checkout = undefined;
  renderCheckout();
}

function captureLogin(update) {
  return run(async active => {
    const request = checkout;
    const entry = update ? selected : undefined;
    if (!key || !request?.login ||
        (update && (!entry?.envelope || entry.summary.type !== "login" || !checkoutKind(entry, request)))) return;
    consumeCheckout();
    byId(entry ? "item-title" : "search").focus();
    const captured = await captureCheckout(request);
    if (!active()) return;
    if (!captured?.password) {
      status("Could not capture a password from the approved page. Start again from the populated form.");
      return;
    }
    if (entry) edit(entry);
    else prepareSiteLogin(request.origin);
    if (captured.username !== null) byId(fieldId("username")).value = captured.username;
    byId(fieldId("password")).value = captured.password;
    status("Review the captured login, then save the item.");
  }, "Could not capture the login. Start again from the original tab.");
}

byId("capture-login").onclick = captureLogin(false);
byId("checkout-update").onclick = captureLogin(true);

byId("checkout-fill").onclick = run(async active => {
  const request = checkout;
  const kind = checkoutKind(selected, request);
  if (!key || !kind || !selected.envelope) return;
  const { id, version, summary: { type, username } } = selected;
  const rows = await api(itemPath());
  if (!active()) return;
  const current = rows.find(row => row.id === id);
  if (!current?.envelope || current.version !== version || current.archived) {
    selected = undefined;
    concealDetail();
    renderCheckout();
    await reload(active);

    if (active()) {
      byId("search").focus();
      status("The checkout item changed or is no longer active. Select an active item to continue.");
    }
    return;
  }
  const secret = await openItemSecret(key, vault.id, id, current, type);
  if (!active()) return;
  consumeCheckout();
  byId("item-title").focus();
  const result = await sendCheckout(request, kind, type === "login" ? { ...secret, username } : secret);
  if (active()) status(result?.filled
    ? "Filled the approved fields on " + request.origin + "."
    : "The checkout request is unavailable or the form changed. Start again from the original tab.");
}, "Could not fill the selected page. Start again from the original tab.");

async function setArchived(active, item, archived) {
  await api(itemPath(item.id) + "/archive", {
    method: "PUT", payload: { expectedVersion: item.version, archived },
  });
  if (!active()) return;
  selected = undefined;
  concealDetail();
  renderCheckout();
  await reload(active);

  if (active()) {
    byId("search").focus();
    status(archived ? "Item archived." : "Item restored from archive.");
  }
}

async function restoreRevision(active, item, revision) {
  const summary = await openItemSummary(key, vault.id, item.id, revision);
  if (!active()) return;
  const secret = await openItemSecret(key, vault.id, item.id, revision, summary.type);
  if (active()) await write(active, item.id, item.version, { summary, secret },
    revision.hasAttachment ? revision : undefined);
}

byId("archive-item").onclick = run(async active => {
  if (selected?.envelope) await setArchived(active, selected, true);
}, "Could not archive this item.");

byId("restore-item").onclick = run(async active => {
  const item = selected;
  if (!item) return;
  if (item.archived) {
    await setArchived(active, item, false);
    return;
  }
  if (item.envelope) return;
  const revisions = await api(itemPath(item.id));
  if (!active()) return;
  const latest = revisions.find(revision => revision.envelope);
  if (latest) await restoreRevision(active, item, latest);
}, "Could not restore this item. Refresh the vault to check whether its trash window expired.");

byId("attachment-download").onclick = run(async active => {
  if (selected?.hasAttachment) await downloadRevisionAttachment(active, selected.id, selected.version);
}, "Could not download this attachment.");


byId("history-button").onclick = run(async active => {
  if (!selected) return;
  const history = byId("history");
  if (!history.hidden) {
    history.hidden = true;
    byId("history-button").setAttribute("aria-expanded", "false");
    return;
  }
  const item = selected;
  const revisions = await api(itemPath(item.id));
  if (!active()) return;
  const list = [];
  for (const revision of revisions) {
    const li = document.createElement("li");
    const label = document.createElement("span");
    label.textContent = "Version " + revision.version +
      (revision.envelope ? "" : " · deleted") + (revision.version === item.version ? " · current" : "");
    li.append(label);
    if (revision.envelope && revision.version !== item.version) {
      const restore = document.createElement("button");
      restore.type = "button";
      restore.textContent = "Restore version " + revision.version;
      restore.onclick = run(visible => restoreRevision(visible, item, revision), "Could not restore this version.");
      li.append(restore);
    }
    if (revision.hasAttachment) {
      const download = document.createElement("button");
      download.type = "button";
      download.textContent = "Download file from version " + revision.version;
      download.onclick = run(active => downloadRevisionAttachment(active, item.id, revision.version),
        "Could not download this attachment.");
      li.append(download);
    }
    list.push(li);
  }
  history.replaceChildren(...list);
  history.hidden = false;
  byId("history-button").setAttribute("aria-expanded", "true");
}, "Could not load version history.");

const toolbarContext = crypto.randomUUID();
function extensionState() {
  if (!csrf || sessionExpires <= Date.now()) return { mode: "signedOut" };
  const account = byId("account-name").textContent;
  if (extensionUnlock && key && !travelClosed && autoLock.check()) {
    return { mode: "unlocked", token: extensionUnlock, account, context: toolbarContext };
  }
  return { mode: "locked", account, context: toolbarContext };
}

function announceExtensionState() {
  if (location.origin === extensionDemoOrigin) {
    window.postMessage({ channel: "openpass-vault-state", state: extensionState() }, extensionDemoOrigin);
  }
}

function activePersonalItem(entry) {
  return entry.envelope && !entry.archived && entry.summary;
}

function personalResult({ id, version, summary }) {
  const item = { id, version, title: summary.title, kind: itemTypes[summary.type].label };
  if (summary.type === "login") {
    item.username = summary.username;
    if (URL.canParse(summary.website)) {
      const url = new URL(summary.website);
      if (["https:", "http:"].includes(url.protocol)) item.site = url.origin;
    }
  }
  return item;
}

function isMatchingLogin(entry, origin, username) {
  return entry.envelope && !entry.archived && entry.summary?.type === "login" &&
    matchesLoginOrigin(entry.summary.website, origin) &&
    (!username || username.trim() === entry.summary.username);
}

async function extensionRequest({ type, token, origin, item, credential, username }) {
  if (type === "state") return extensionState();
  if (type === "navigate" || type === "choose-vault") {
    if (!sessionReady || !csrf || extensionState().mode === "signedOut") return false;
    if (type === "navigate" && item === "sign-out") {
      byId("sign-out").click();
      return true;
    }
    if (busy || travelClosed || !autoLock.check() || document.querySelector("dialog[open]")) return false;
    if (type === "choose-vault") openAccountView("vaults-view");
    else if (item === "account-view") openAccountView("profile-view");
    else return false;
    return true;
  }
  if (type === "lock") {
    lockWithMessage("Vault locked.");
    return true;
  }
  if (busy || !token || extensionState().token !== token) return null;
  const started = epoch;
  const active = () => epoch === started && extensionState().token === token;
  busy = true;
  try {
    const session = await api("/v1/session");
    if (session.csrf !== csrf) {
      signedOut();
      return null;
    }
    if (!active()) return null;
    if (type === "verify") return true;
    const snapshots = await readEntries(active);
    if (!active()) return null;
    if (type === "directory") {
      // Return display metadata only. No secret, free-form fields or full URLs.
      return snapshots.filter(activePersonalItem).map(personalResult);
    }
    if (type === "show-item") {
      const current = snapshots.find(entry => activePersonalItem(entry) &&
        entry.id === item?.id && entry.version === item.version);
      if (!current || !byId("item-form").hidden || document.querySelector("dialog[open]")) return false;
      entries = snapshots;
      clearHealthReport();
      renderTags();
      select(current, { focus: true });
      return true;
    }
    if (type === "matches") {
      return snapshots.filter(entry => isMatchingLogin(entry, origin, username))
        .map(({ id, version, summary }) => ({ id, version, title: summary.title, username: summary.username }));
    }
    if (type === "fill") {
      const entry = item && snapshots.find(entry => entry.id === item.id && entry.version === item.version &&
        isMatchingLogin(entry, origin));
      if (!entry) return null;
      const secret = await openItemSecret(key, vault.id, entry.id, entry, "login");
      return active() ? { username: entry.summary.username, password: secret.password } : null;
    }
    if (type !== "save" || !matchesLoginOrigin(origin, origin) ||
        typeof credential?.password !== "string" || !credential.password || credential.password.length > 400 ||
        !(credential.username === null || (typeof credential.username === "string" && credential.username.length <= 240))) {
      return null;
    }
    const existing = item && snapshots.find(entry => entry.id === item.id && entry.version === item.version &&
      isMatchingLogin(entry, origin, credential.username));
    if (item && !existing) return null;
    const summary = existing ? { ...existing.summary } : {
      type: "login", title: new URL(origin).hostname, website: origin, username: credential.username?.trim() ?? "",
    };
    return await write(active, existing?.id ?? crypto.randomUUID(), existing?.version ?? 0,
      { summary, secret: { password: credential.password } }, existing?.hasAttachment ? existing : undefined);
  } catch (error) {
    if (error instanceof RequestError && error.statusCode === 401) signedOut();
    if (error instanceof RequestError && error.statusCode === 423) await handleTravelDenial(error);
    return null;
  } finally {
    busy = false;
  }
}

if (location.origin === extensionDemoOrigin && window === window.top) {
  window.addEventListener("message", async event => {
    if (event.source !== window || event.origin !== extensionDemoOrigin ||
        event.data?.channel !== "openpass-extension-request") return;
    const { id } = event.data;
    const result = await extensionRequest(event.data);
    window.postMessage({ channel: "openpass-vault-response", id, result }, extensionDemoOrigin);
  });
  window.addEventListener("pageshow", announceExtensionState);
  document.addEventListener("visibilitychange", announceExtensionState);
}

let checkoutExpired = false;
const pendingCheckout = checkoutRequest(() => { checkoutExpired = true; });
// The Android bridge accepts sign-in only at the exact home URL. Show the
// normal, user-initiated sign-in action even if the account session is still valid.
const employeeSignIn = globalThis.openPassDevice && location.hash === "#employee-sign-in";
if (employeeSignIn) history.replaceState(null, "", "/");
await openSession(() => api("/v1/session"), async (active, session) => {
  if (!active()) return;
  if (employeeSignIn) {
    signedOut();
    status("Sign in again, then choose your company in My vaults.");
    byId("sign-in-link").focus();
    return;
  }
  if (session.sharedGuest) {
    location.replace("/shared/");
    return;
  }
  csrf = session.csrf;
  accountAuditBinding = await accountAuditSessionBinding(session).catch(() => undefined);
  if (!active()) return;
  deviceAccess = session.trustedDevices === true;
  if (session.account) {
    const username = session.account.username || session.account.subject;
    byId("account-name").textContent = username;
    byId("profile-name").textContent = username;
    byId("vault-account").textContent = "Signed in as " + username + " · " + session.account.tenant;
  }
  sessionExpires = session.expires;
  if (session.browserOfflineAccessDisabled === true) await disableOfflineUnlock().catch(() => {});
  if (!active()) return;
  Object.assign(autoFillAllowed, autoFillPermissions(session));
  byId("family-link").hidden = !session.familyAvailable;
  byId("browser-handoff-link").hidden = !session.browserHandoffAvailable;
  byId("family-benefit-link").hidden = !session.familyBenefitAvailable;
  byId("organization-link").hidden = !session.organizationAdmin;
  await refreshTravel();
  if (!active()) return;
  if (!travelClosed) {
    try {
      const initial = await api("/v1/vault");
      if (!active()) return;
      if (initial !== null && (!initial?.id || !initial.key?.wrapped)) throw new Error("Incomplete vault response");
      vault = initial;
      await recoveryControls.refresh(active).catch(() => {});
      if (!active()) return;
      configureUnlock();
    } catch (error) {
      if (!active()) return;
      if (!(error instanceof RequestError && error.statusCode === 423)) throw error;
      await handleTravelDenial(error);
      if (!active()) return;
      observeTravel();
    }
  }
  lock();
  if (autoLock.setAccessDeadline(session.expires)) {
    // The initial lock invalidates pending work, including a managed member lookup.
    sessionReady = true;
    refreshHome();
    showIncidentReturnHint();
    travelControls.render(travel);
    travelPoll = setInterval(observeTravel, 30_000);
  }
}, error => {
  const needsSignIn = error instanceof RequestError && error.statusCode === 401;
  signedOut({ preserveCheckout: needsSignIn });
  if (!needsSignIn) {
    byId("lookup-failed").hidden = false;
    byId("retry-lookup").onclick = () => location.reload();
    byId("sign-in").hidden = true;
  }
});
const request = await pendingCheckout;
if (request && csrf && !travelClosed) {
  checkout = request;
  renderCheckout();
} else if (checkoutExpired && csrf && !travelClosed) {
  status("The form request expired. Return to the login page, open the openPass popup, and choose Open form tools in vault.");
}
announceExtensionState();
