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
import { healthMessages, readSiteCatalog, renderSecurityReview } from "./credential-health.mjs";
import { securityOverview } from "./security-overview.mjs";
import { inspectReviewSources, ReviewSourceChanged } from "./security-review-sources.mjs";
import { openWork } from "./employee-crypto.mjs";
import { createWalletPasskeyControls } from "./wallet-passkey-controls.mjs";
import { createItemLinkControls } from "./item-link-controls.mjs";
import { createVaultPicker } from "./vault-picker.mjs";
import { createMigrationControls } from "./migration-controls.mjs";

const byId = id => document.getElementById(id);
const status = message => { byId("status").textContent = message; };

let csrf;
let deviceAccess = false;
const devices = deviceControls({ api, run, status, currentVault: () => vault, currentKey: () => key,
  unlocked: showUnlocked, lock: lockWithMessage, signedOut: sessionEnded, travelDenied });
let vault;
let key;
let entries = [];
let lastHealthCheckAt;
let lastSecurityOverview;
let lastHealthCandidate;
let healthScanRevision = 0;
let findingModel;
let healthDetailSelection;
let healthScopeSelectionRequired = false;
const sharedReviews = new Map();
let sharedChoices = [];
let sharedReviewTimer;
const unavailableSharedReviews = new Set();
const employeeReviews = new Map();
let employeeChoices = [];
let employeeReviewTimer;
const unavailableEmployeeReviews = new Set();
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
  showAccount(false);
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
  selected = undefined;
  forgetSharedReview();
  unavailableSharedReviews.clear();
  sharedChoices = [];
  byId("health-shared").open = false;
  byId("health-shared-vault").replaceChildren(new Option("Choose a shared vault", ""));
  byId("health-shared-status").textContent = "";
  forgetEmployeeReview();
  unavailableEmployeeReviews.clear();
  employeeChoices = [];
  byId("health-employee").open = false;
  byId("health-employee-vault").replaceChildren(new Option("Choose a company", ""));
  byId("health-employee-status").textContent = "";
  byId("items").replaceChildren();
  healthScopeSelectionRequired = false;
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
  if (!leaving && sessionReady) refreshHome();
  byId("travel-blocked").hidden = !csrf || !travelClosed;
  byId("session-actions").hidden = !csrf;
  byId("sign-in").hidden = Boolean(csrf);
  announceExtensionState();
}

function signedOut({ preserveCheckout = false } = {}) {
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

function closeHealthDetail(restoreFocus = false, retiring = false) {
  const detail = byId("health-detail");
  const focusedInside = detail.contains(document.activeElement);
  const caller = healthDetailSelection?.caller;
  healthDetailSelection = undefined;
  detail.hidden = true;
  byId("health-detail-facts").replaceChildren();
  byId("health-detail-reasons").replaceChildren();
  byId("health-detail-next").textContent = "";
  if (retiring && focusedInside) {
    const fallback = byId("credential-health").querySelector("summary");
    if (fallback?.getClientRects().length) fallback.focus();
  } else if (restoreFocus) {
    const fallback = byId("health-scope").disabled
      ? byId("health-form").querySelector('button[type="submit"]') : byId("health-scope");
    (caller?.isConnected && !caller.disabled ? caller : fallback)?.focus();
  }
}

function clearHealthReport() {
  closeHealthDetail(false, true);
  byId("health-review-available").hidden = !healthScopeSelectionRequired;
  byId("health-form").querySelector('button[type="submit"]').disabled = healthScopeSelectionRequired;
  lastHealthCheckAt = undefined;
  lastSecurityOverview = undefined;
  lastHealthCandidate = undefined;
  const scope = byId("health-scope");
  scope.replaceChildren(new Option("All unlocked vaults in this review", ""));
  scope.disabled = true;
  const coverage = byId("health-coverage");
  coverage.textContent = "";
  coverage.hidden = true;
  const counts = byId("health-counts");
  counts.textContent = "";
  counts.hidden = true;
  byId("health-summary").textContent = healthScopeSelectionRequired ?
    "The selected vault is no longer available. Its protected review was removed. " +
    "Choose Review all available vaults to start a new review." : "";
  const findings = byId("health-findings");
  findings.setAttribute("aria-label", "Credential findings");
  findings.replaceChildren();
}

function requireHealthScopeSelection() {
  healthScopeSelectionRequired = true;
  clearHealthReport();
  byId("health-review-available").focus();
}

byId("health-review-available").onclick = () => {
  if (!healthScopeSelectionRequired || !key || busy || !autoLock.check()) return;
  healthScopeSelectionRequired = false;
  byId("health-review-available").hidden = true;
  byId("health-form").querySelector('button[type="submit"]').disabled = false;
  byId("health-form").requestSubmit();
};

function forgetSharedReview(vaultId) {
  if (vaultId) sharedReviews.delete(vaultId);
  else sharedReviews.clear();
  if (!sharedReviews.size) {
    clearInterval(sharedReviewTimer);
    sharedReviewTimer = undefined;
  }
  byId("health-shared-code").value = "";
}

function sharedPath(choice) {
  return (choice.household ? "/v1/household-vaults/" : "/v1/shared-vaults/") +
    encodeURIComponent(choice.id);
}

async function verifySharedReview(current) {
  try {
    const latest = await api(current.path);
    return sharedReviews.get(current.id) === current && latest.id === current.id &&
      latest.keyGeneration === current.keyGeneration;
  } catch (error) {
    if (error instanceof RequestError && [403, 404].includes(error.statusCode)) return false;
    throw error;
  }
}

function retireSharedReview(current) {
  if (sharedReviews.get(current.id) !== current) return;
  const narrowed = healthScopeSelectionRequired || byId("health-scope").value === current.id;
  forgetSharedReview(current.id);
  unavailableSharedReviews.add(current.id);
  if (byId("health-shared-vault").value === current.id) byId("health-shared-vault").value = "";
  if (narrowed) {
    requireHealthScopeSelection();
    return;
  }
  clearHealthReport();
  byId("health-summary").textContent = "Shared vault access changed. Its findings were removed; checking available vaults again.";
  setTimeout(() => {
    if (key && !busy && !healthScopeSelectionRequired && autoLock.check()) byId("health-form").requestSubmit();
  }, 0);
}

function monitorSharedReview() {
  if (busy || !key || !autoLock.check()) return;
  for (const current of sharedReviews.values()) {
    if (current.checking) continue;
    current.checking = true;
    void verifySharedReview(current).then(available => {
      if (!available) retireSharedReview(current);
    }).catch(error => {
      if (sharedReviews.get(current.id) !== current) return;
      if (error instanceof RequestError && error.statusCode === 401) sessionEnded(false);
      else retireSharedReview(current);
    }).finally(() => { current.checking = false; });
  }
}

byId("health-load-shared").onclick = run(async active => {
  if (!key || !byId("health-shared").open) return;
  const directory = await api("/v1/vault-directory");
  if (!active()) return;
  sharedChoices = [
    ...(directory.shared ?? []).map(choice => ({ ...choice, household: false,
      label: "Shared vault " + choice.id.slice(-8) })),
    ...(directory.household?.vaults ?? []).map(choice => ({ ...choice, household: true,
      label: "Family · " + (directory.family ?? "Family") + " · " + (choice.group ?? "Shared") })),
  ];
  const selector = byId("health-shared-vault");
  const selected = selector.value;
  selector.replaceChildren(new Option("Choose a shared vault", ""), ...sharedChoices.map(choice =>
    new Option(choice.label, choice.id)));
  if (sharedChoices.some(choice => choice.id === selected)) selector.value = selected;
  for (const review of sharedReviews.values()) {
    if (!sharedChoices.some(choice => choice.id === review.id)) retireSharedReview(review);
  }
  byId("health-shared-status").textContent = sharedChoices.length
    ? "Choose a vault and scan to add it. Enter its unlock code when prompted."
    : "No shared vault is currently assigned to this account.";
}, "Could not load shared vaults.");

byId("health-shared-vault").onchange = () => {
  byId("health-shared-code").value = "";
  if (healthScopeSelectionRequired) requireHealthScopeSelection();
  else clearHealthReport();
};
byId("health-shared").addEventListener("toggle", () => {
  if (byId("health-shared").open || !sharedReviews.size && !unavailableSharedReviews.size) return;
  const narrowed = healthScopeSelectionRequired ||
    [...sharedReviews.values()].some(review => byId("health-scope").value === review.id);
  forgetSharedReview();
  unavailableSharedReviews.clear();
  if (narrowed) {
    requireHealthScopeSelection();
    return;
  }
  clearHealthReport();
  if (key && !busy && !healthScopeSelectionRequired && autoLock.check()) byId("health-form").requestSubmit();
});

function employeeCall(action, company, handle, details = {}) {
  return api("/v1/employee/" + action, { method: "POST", payload: { company, handle, details } });
}

function forgetEmployeeReview(companyId) {
  const previous = companyId ? [employeeReviews.get(companyId)] : [...employeeReviews.values()];
  if (companyId) employeeReviews.delete(companyId);
  else employeeReviews.clear();
  if (!employeeReviews.size) {
    clearInterval(employeeReviewTimer);
    employeeReviewTimer = undefined;
  }
  for (const review of previous) {
    if (review?.handle && csrf) void employeeCall("lock", review.id, review.handle).catch(() => {});
  }
}

async function verifyEmployeeReview(current) {
  if (employeeReviews.get(current.id) !== current || Date.now() >= current.until) return false;
  try {
    const { items } = await employeeCall("list", current.id, current.handle);
    if (!Array.isArray(items) || employeeReviews.get(current.id) !== current) return false;
    const listing = JSON.stringify(items.map(({ id, generation, revision, role, audience }) =>
      [id, generation, revision, role, audience]));
    if (current.listing === undefined) current.listing = listing;
    current.items = items;
    return current.listing === listing;
  } catch (error) {
    if (error instanceof RequestError && [403, 404, 409].includes(error.statusCode)) return false;
    throw error;
  }
}

function retireEmployeeReview(current) {
  if (employeeReviews.get(current.id) !== current) return;
  const narrowed = healthScopeSelectionRequired || byId("health-scope").value === current.sourceId;
  forgetEmployeeReview(current.id);
  unavailableEmployeeReviews.add(current.id);
  if (byId("health-employee-vault").value === current.id) byId("health-employee-vault").value = "";
  if (narrowed) {
    requireHealthScopeSelection();
    return;
  }
  clearHealthReport();
  byId("health-summary").textContent = "Employee access changed. Its findings were removed; checking available vaults again.";
  setTimeout(() => {
    if (key && !busy && !healthScopeSelectionRequired && autoLock.check()) byId("health-form").requestSubmit();
  }, 0);
}

function monitorEmployeeReview() {
  if (busy || !key || !autoLock.check()) return;
  for (const current of employeeReviews.values()) {
    if (current.checking) continue;
    current.checking = true;
    void verifyEmployeeReview(current).then(available => {
      if (!available) retireEmployeeReview(current);
    }).catch(error => {
      if (employeeReviews.get(current.id) !== current) return;
      if (error instanceof RequestError && error.statusCode === 401) sessionEnded(false);
      else retireEmployeeReview(current);
    }).finally(() => { current.checking = false; });
  }
}

byId("health-load-employee").onclick = run(async active => {
  if (!key || !byId("health-employee").open) return;
  const directory = await api("/v1/vault-directory");
  if (!active()) return;
  employeeChoices = (directory.businesses ?? []).filter(choice => choice.employee === true)
    .map(choice => ({ id: choice.id, label: "Employee · " + choice.id }));
  const selector = byId("health-employee-vault");
  const selected = selector.value;
  selector.replaceChildren(new Option("Choose a company", ""), ...employeeChoices.map(choice =>
    new Option(choice.label, choice.id)));
  if (employeeChoices.some(choice => choice.id === selected)) selector.value = selected;
  for (const review of employeeReviews.values()) {
    if (!employeeChoices.some(choice => choice.id === review.id)) retireEmployeeReview(review);
  }
  byId("health-employee-status").textContent = employeeChoices.length
    ? "Choose a company and scan to add it. Included companies keep their original sign-in deadline."
    : "No Employee vault is currently assigned to this account.";
}, "Could not load Employee vaults.");

byId("health-employee-vault").onchange = () => {
  if (healthScopeSelectionRequired) requireHealthScopeSelection();
  else clearHealthReport();
};
byId("health-employee").addEventListener("toggle", () => {
  if (byId("health-employee").open || !employeeReviews.size && !unavailableEmployeeReviews.size) return;
  const narrowed = healthScopeSelectionRequired ||
    [...employeeReviews.values()].some(review => byId("health-scope").value === review.sourceId);
  forgetEmployeeReview();
  unavailableEmployeeReviews.clear();
  if (narrowed) {
    requireHealthScopeSelection();
    return;
  }
  clearHealthReport();
  if (key && !busy && !healthScopeSelectionRequired && autoLock.check()) byId("health-form").requestSubmit();
});

function healthCheckTime(date) {
  return new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" }).format(date);
}

function holdEarlierHealthFindings() {
  closeHealthDetail(false, true);
  byId("health-scope").disabled = true;
  const findings = byId("health-findings");
  findings.setAttribute("aria-label", lastHealthCheckAt ? "Earlier credential findings" : "Credential findings");
  for (const button of findings.querySelectorAll("button")) button.disabled = true;
  byId("health-counts").hidden = true;
}

function healthCheckIncomplete(reason) {
  holdEarlierHealthFindings();
  if (lastSecurityOverview) renderSecurityReview(byId("health-counts"), lastSecurityOverview,
    { incompleteReason: reason, onRetry: () => byId("health-form").requestSubmit() });
  const earlier = lastHealthCheckAt
    ? "Earlier scan results from " + healthCheckTime(lastHealthCheckAt) + " remain below and may be outdated."
    : "No completed scan is available.";
  byId("health-summary").textContent = "Check incomplete: " + reason + ". " + earlier +
    " Select Scan logins to retry.";
}

function healthSummary(found, eligible, catalogChecked, includesAnother = false,
  unavailableVaults = 0) {
  const incomplete = catalogChecked
    ? "Breach coverage is limited to the selected site catalog; account 2FA and recovery readiness were not checked."
    : "Site breaches, account 2FA and recovery readiness were not checked.";
  const warning = unavailableVaults === 1
    ? "A selected vault is unavailable; this is not an all-clear. "
    : unavailableVaults > 1 ? "Selected vaults are unavailable; this is not an all-clear. " : "";
  if (!eligible) return "No active logins in " + (includesAnother ? "the selected vaults" : "Personal") +
    " to check. " + warning + incomplete;
  if (found) return "Logins with findings: " + found + ". " +
    warning + incomplete;
  if (unavailableVaults) return "No findings among " + eligible + " available active " +
    (eligible === 1 ? "login" : "logins") + ". " + warning + incomplete;
  return "No findings in completed checks for " + eligible +
    (eligible === 1 ? " active login. " : " active logins. ") + incomplete;
}

async function currentHealthFinding(candidate, row, active) {
  if (!key || !active() || lastHealthCandidate !== candidate ||
      !lastSecurityOverview?.rows.some(item => item.vaultId === row.vaultId && item.id === row.id)) return null;
  const snapshots = candidate.eligible.filter(entry => entry.vaultId === row.vaultId && entry.id === row.id &&
    entry.summary?.type === "login");
  if (snapshots.length !== 1) return null;
  const snapshot = snapshots[0];
  if (row.vaultId === "personal") {
    const current = (await api(itemPath())).find(entry => entry.id === row.id);
    if (!active() || lastHealthCandidate !== candidate) return null;
    if (!itemReviewRevision(current) || itemReviewRevision(current) !== itemReviewRevision(snapshot)) {
      clearHealthReport();
      healthCheckIncomplete("the selected login changed after the scan");
      return null;
    }
  } else {
    const employee = [...employeeReviews.values()].find(review => review.sourceId === row.vaultId);
    if (employee) {
      if (!await verifyEmployeeReview(employee)) {
        retireEmployeeReview(employee);
        return null;
      }
    } else {
      const shared = sharedReviews.get(row.vaultId);
      if (!shared || !await verifySharedReview(shared)) {
        if (shared) retireSharedReview(shared);
        return null;
      }
      let current;
      try {
        current = (await api(shared.path + "/items")).find(entry => entry.id === row.id);
      } catch (error) {
        if (error instanceof RequestError && [403, 404].includes(error.statusCode)) {
          retireSharedReview(shared);
          return null;
        }
        throw error;
      }
      if (!active() || lastHealthCandidate !== candidate) return null;
      if (!itemReviewRevision(current) || itemReviewRevision(current) !== itemReviewRevision(snapshot)) {
        clearHealthReport();
        healthCheckIncomplete("the selected login changed after the scan");
        return null;
      }
    }
    if (!active() || lastHealthCandidate !== candidate) return null;
  }
  return snapshot;
}

async function checkedHealthFinding(candidate, row, active) {
  try {
    return await currentHealthFinding(candidate, row, active);
  } catch (error) {
    if (active()) healthCheckIncomplete("the selected source could not be checked");
    throw error;
  }
}
function showHealthDetail(candidate, row, snapshot, caller) {
  closeHealthDetail();
  const source = candidate.vaults.find(vaultRow => vaultRow.id === row.vaultId);
  byId("health-detail-facts").replaceChildren(...describe([
    ["Saved login", snapshot.summary.title],
    ["Service or website", snapshot.summary.website || "Not supplied"],
    ["Account", snapshot.summary.username || "Not supplied"],
    ["Source vault", source?.label ?? "Other vault"],
  ]));
  const reasons = row.flags.map(flag => {
    const item = document.createElement("li");
    item.textContent = flag === "weak" && row.weakReason
      ? "Weak password. " + row.weakReason + " Replace it with a longer, unique password."
      : healthMessages[flag];
    return item;
  });
  byId("health-detail-reasons").replaceChildren(...reasons);
  byId("health-detail-next").textContent = "Review this saved login and verify any change at its website. " +
    "Viewing or editing the vault item alone does not prove the website accepted a change.";
  byId("health-detail-open").textContent = row.vaultId === "personal"
    ? "Open saved login" : "Open source vault";
  healthDetailSelection = { candidate, row, snapshot, caller };
  byId("health-detail").hidden = false;
  byId("health-detail-heading").focus();
}

byId("health-detail-close").onclick = () => closeHealthDetail(true);
byId("health-detail-open").onclick = run(async active => {
  const current = healthDetailSelection;
  if (!current || !await checkedHealthFinding(current.candidate, current.row, active)) return;
  const { row, snapshot } = current;
  if (row.vaultId === "personal") {
    const entry = entries.find(item => item.id === row.id &&
      itemReviewRevision(item) === itemReviewRevision(snapshot));
    if (!entry) return;
    closeHealthDetail();
    select(entry, { focus: true });
    return;
  }
  const employee = [...employeeReviews.values()].find(review => review.sourceId === row.vaultId);
  closeHealthDetail();
  if (employee) location.assign("/employee/#company=" + encodeURIComponent(employee.id));
  else location.assign("/shared/#vault=" + encodeURIComponent(row.vaultId));
}, "Could not open the selected login.");

function healthResult({ id, vaultId, title, service, username, vaultLabel, flags, weakReason }) {
  const row = document.createElement("li");
  const item = document.createElement("button");
  item.type = "button";
  const serviceLabel = service || title;
  item.textContent = "Vault: " + vaultLabel + " · Service: " + serviceLabel +
    " · Account: " + (username || "Not supplied") +
    (serviceLabel === title ? "" : " · Saved login: " + title);
  item.dataset.entryId = id;
  item.dataset.vaultId = vaultId;
  item.onclick = run(async active => {
    const candidate = lastHealthCandidate;
    const row = lastSecurityOverview?.rows.find(finding => finding.id === id && finding.vaultId === vaultId);
    if (!candidate || !row) return;
    const snapshot = await checkedHealthFinding(candidate, row, active);
    if (snapshot && active()) showHealthDetail(candidate, row, snapshot, item);
  }, "Could not inspect the selected finding.");
  const list = document.createElement("ul");
  for (const flag of flags) {
    const finding = document.createElement("li");
    finding.textContent = flag === "weak" && weakReason
      ? "Weak password. " + weakReason + " Replace it with a longer, unique password."
      : healthMessages[flag];
    list.append(finding);
  }
  row.append(item, list);
  return row;
}

function handleHealthScanError(error, active) {
  if (!active()) return;
  if (error instanceof ReviewSourceChanged) {
    clearHealthReport();
    healthCheckIncomplete("vault access changed during the scan");
    return;
  }
  if (error instanceof RequestError && [403, 404].includes(error.statusCode)) {
    lockWithMessage("Vault access changed. Unlock a permitted vault to continue.");
    return;
  }
  if (!(error instanceof RequestError && [401, 423].includes(error.statusCode))) {
    healthCheckIncomplete("the latest scan did not finish");
  }
  throw error;
}

function renderHealthScope(candidate, selectedVaultId) {
  closeHealthDetail(false, true);
  const { vaults, eligible, findings, catalog } = candidate;
  const overview = securityOverview({ vaults,
    eligible: eligible.map(entry => ({ id: entry.id, vaultId: entry.vaultId, type: "login" })), findings,
    selectedVaultId, checkedAt: lastHealthCheckAt });
  if (["findings", "checked-categories-clear", "empty"].includes(overview.state)) {
    const model = findingModel.reviewFindingSummary({ vaults, eligible, findings, selectedVaultId,
      checkedAt: lastHealthCheckAt, scopeRevision: candidate.revision });
    if (model.eligible !== overview.eligible || model.affected !== overview.affected ||
        model.counts.weak !== overview.counts.weak || model.counts.reused !== overview.counts.reused) {
      throw new ReviewSourceChanged();
    }
    overview.eligible = model.eligible;
    overview.affected = model.affected;
    overview.counts.weak = model.counts.weak;
    overview.counts.reused = model.counts.reused;
  }
  lastSecurityOverview = overview;
  const scope = new Set(selectedVaultId ? [selectedVaultId] : vaults.filter(row => row.unlocked && row.permitted)
    .map(row => row.id));
  const reused = new Set(overview.rows.filter(row => row.flags.includes("reused"))
    .map(row => JSON.stringify([row.vaultId, row.id])));
  const labels = new Map(vaults.map(row => [row.id, row.label]));
  const visible = findings.filter(row => scope.has(row.vaultId)).map(row => ({ ...row,
    vaultLabel: labels.get(row.vaultId) ?? "Other vault",
    flags: row.flags.filter(flag => flag !== "reused" || reused.has(JSON.stringify([row.vaultId, row.id]))) }))
    .filter(row => row.flags.length);
  byId("health-findings").replaceChildren(...visible.map(healthResult));
  byId("health-counts").setAttribute("aria-label", overview.scope.join(", ") + " security review");
  renderSecurityReview(byId("health-counts"), overview, {
    onReview: row => {
      const button = [...byId("health-findings").querySelectorAll("button")]
        .find(item => item.dataset.entryId === row.id && item.dataset.vaultId === row.vaultId);
      button?.click();
    },
    onCategory: (_category, flag) => {
      const row = overview.rows.find(item => !flag || item.flags.includes(flag));
      const button = [...byId("health-findings").querySelectorAll("button")]
        .find(item => item.dataset.entryId === row?.id && item.dataset.vaultId === row?.vaultId);
      button?.focus();
    },
  });
  byId("health-summary").textContent = healthSummary(visible.length, overview.eligible,
    Boolean(catalog), [...scope].some(id => id !== "personal"), overview.unavailableVaults);
}

function publishHealthScan(snapshots, findings, catalog, includedSharedReviews, includedEmployees) {
  const previousScope = byId("health-scope").value;
  entries = snapshots.filter(entry => entry.vaultId === "personal");
  clearHealthReport();
  renderTags();
  renderList();
  lastHealthCheckAt = new Date();
  const coverage = byId("health-coverage");
  coverage.textContent = "Last completed scan: " + healthCheckTime(lastHealthCheckAt) + ". " +
    (catalog ? "Site catalog dated " + catalog.asOf + " (" + catalog.sites.size + " hosts)."
      : "Site checks require a catalog.");
  coverage.hidden = false;
  const eligible = snapshots.filter(entry => !entry.archived && !entry.trashed && !entry.restricted &&
    entry.summary?.type === "login");
  const vaults = [{ id: "personal", label: "Personal", unlocked: true, permitted: true }];
  for (const review of includedSharedReviews) vaults.push({ id: review.id, label: review.label,
    unlocked: true, permitted: true });
  for (let index = 0; index < unavailableSharedReviews.size; index++) {
    vaults.push({ id: "unavailable-shared-" + index, label: "Shared unavailable",
      unlocked: false, permitted: false });
  }
  for (const review of includedEmployees) vaults.push({ id: review.sourceId, label: review.label,
    unlocked: true, permitted: true });
  for (let index = 0; index < unavailableEmployeeReviews.size; index++) {
    vaults.push({ id: "unavailable-employee-" + index, label: "Employee unavailable",
      unlocked: false, permitted: false });
  }
  const candidate = { vaults, eligible, findings, catalog, includedSharedReviews, includedEmployees,
    revision: ++healthScanRevision };
  lastHealthCandidate = candidate;
  const selector = byId("health-scope");
  selector.replaceChildren(new Option("All unlocked vaults in this review", ""),
    ...vaults.filter(row => row.unlocked && row.permitted)
      .map(row => new Option(row.label + " only", row.id)));
  if ([...selector.options].some(option => option.value === previousScope)) selector.value = previousScope;
  selector.disabled = false;
  try {
    renderHealthScope(candidate, selector.value || null);
  } catch {
    clearHealthReport();
    healthCheckIncomplete("the current finding model could not reconcile this review");
    return false;
  }
  return true;
}

byId("health-scope").onchange = async () => {
  const candidate = lastHealthCandidate;
  if (!candidate || !key || busy || !autoLock.check()) return;
  const selector = byId("health-scope");
  const selected = selector.value || null;
  selector.disabled = true;
  byId("health-counts").hidden = true;
  byId("health-findings").replaceChildren();
  byId("health-summary").textContent = "Checking the selected review scope.";
  const sourceCurrent = async (source, verify, retire) => {
    try {
      if (await verify(source)) return true;
      retire(source);
    } catch (error) {
      if (error instanceof RequestError && error.statusCode === 401) sessionEnded(false);
      else retire(source);
    }
    return false;
  };
  try {
    for (const review of candidate.includedSharedReviews) {
      if (!await sourceCurrent(review, verifySharedReview, retireSharedReview)) return;
    }
    for (const review of candidate.includedEmployees) {
      if (!await sourceCurrent(review, verifyEmployeeReview, retireEmployeeReview)) return;
    }
    if (lastHealthCandidate !== candidate || !key || !autoLock.check()) return;
    renderHealthScope(candidate, selected);
  } catch {
    clearHealthReport();
    byId("health-summary").textContent = "The selected review could not be shown. Scan logins again.";
  } finally {
    if (lastHealthCandidate === candidate) selector.disabled = false;
  }
};

function itemReviewRevision(row) {
  if (!Number.isSafeInteger(row?.version) || row.version < 1) return "";
  return JSON.stringify([row.version, Boolean(row.envelope), Boolean(row.archived),
    Boolean(row.trashed), Boolean(row.restricted)]);
}

function employeeReviewRevision(row) {
  if (!Number.isSafeInteger(row?.generation) || row.generation < 1 ||
      !Number.isSafeInteger(row.revision) || row.revision < 1 ||
      typeof row.role !== "string" || !row.role ||
      typeof row.audience !== "string" || !row.audience) return "";
  return JSON.stringify([row.generation, row.revision, row.role, row.audience]);
}

byId("health-form").onsubmit = run(async active => {
  if (!key || healthScopeSelectionRequired) return;
  holdEarlierHealthFindings();
  byId("health-summary").textContent = lastHealthCheckAt
    ? "Checking logins. Earlier scan results may be outdated until this finishes."
    : "Checking logins.";
  try {
    findingModel ??= await import("./security-finding-model.mjs");
  } catch {
    if (active()) healthCheckIncomplete("the security review model is unavailable");
    return;
  }
  if (!active()) return;
  const file = byId("health-catalog").files[0];
  let catalog;
  if (file) {
    try {
      catalog = await readSiteCatalog(file);
    } catch {
      if (active()) {
        healthCheckIncomplete("the site catalog is invalid");
        status("Choose a valid version 1 site catalog up to 1 MiB.");
      }
      return;
    }
  }
  if (!active()) return;
  let snapshots;
  let findings;
  let includedSharedReviews = [];
  let includedEmployees = [];
  try {
    const sourceVault = vault;
    const sources = [{
      id: "personal",
      verify: async () => {
        const latest = await api("/v1/vault");
        return latest?.id === sourceVault.id &&
          latest.key?.rotation?.generation === sourceVault.key?.rotation?.generation;
      },
      read: () => readEntries(active),
      revisions: () => api(itemPath()),
      revisionOf: itemReviewRevision,
      open: entry => openItemSecret(key, sourceVault.id, entry.id, entry, "login"),
    }];
    const selectedShared = byId("health-shared").open ? byId("health-shared-vault").value : "";
    if (!byId("health-shared").open && sharedReviews.size) forgetSharedReview();
    if (selectedShared) {
      const choice = sharedChoices.find(row => row.id === selectedShared);
      if (!choice) throw new ReviewSourceChanged();
      if (sharedReviews.has(choice.id) && sharedReviews.get(choice.id).path !== sharedPath(choice)) {
        forgetSharedReview(choice.id);
      }
      const codeField = byId("health-shared-code");
      const code = codeField.value.trim();
      codeField.value = "";
      if (!sharedReviews.has(choice.id)) {
        if (!code) {
          healthCheckIncomplete("the selected shared vault needs its unlock code");
          byId("health-shared-status").textContent = "Enter the shared vault unlock code to include it.";
          return;
        }
        const current = await api(sharedPath(choice));
        if (!active()) return;
        let sharedKey;
        try {
          sharedKey = await unlockKey(choice.id, current.key, code);
        } catch {
          if (active()) {
            healthCheckIncomplete("the selected shared vault could not be unlocked");
            byId("health-shared-status").textContent = "Check the shared vault unlock code and retry.";
          }
          return;
        }
        if (!active()) return;
        sharedReviews.set(choice.id, { id: choice.id, label: choice.label, path: sharedPath(choice),
          key: sharedKey, keyGeneration: current.keyGeneration });
      }
      unavailableSharedReviews.delete(choice.id);
    }
    includedSharedReviews = byId("health-shared").open ? [...sharedReviews.values()] : [];
    if (includedSharedReviews.length) {
      byId("health-shared-status").textContent = includedSharedReviews.length + " shared " +
        (includedSharedReviews.length === 1 ? "vault" : "vaults") + " unlocked for this review.";
    }
    for (const includedShared of includedSharedReviews) {
      sources.push({
        id: includedShared.id,
        verify: () => verifySharedReview(includedShared),
        read: async () => {
          let rows;
          try {
            rows = await api(includedShared.path + "/items");
          } catch (error) {
            if (error instanceof RequestError && [403, 404].includes(error.statusCode)) {
              throw new ReviewSourceChanged();
            }
            throw error;
          }
          if (!active() || sharedReviews.get(includedShared.id) !== includedShared) {
            throw new ReviewSourceChanged();
          }
          return Promise.all(rows.map(async row => ({ ...row, summary: row.envelope
            ? await openItemSummary(includedShared.key, includedShared.id, row.id, row) : null })));
        },
        revisions: async () => {
          try {
            return await api(includedShared.path + "/items");
          } catch (error) {
            if (error instanceof RequestError && [403, 404].includes(error.statusCode)) {
              throw new ReviewSourceChanged();
            }
            throw error;
          }
        },
        revisionOf: itemReviewRevision,
        open: entry => openItemSecret(includedShared.key, includedShared.id, entry.id, entry, "login"),
      });
    }
    const selectedEmployee = byId("health-employee").open ? byId("health-employee-vault").value : "";
    if (!byId("health-employee").open && employeeReviews.size) forgetEmployeeReview();
    if (selectedEmployee) {
      const choice = employeeChoices.find(row => row.id === selectedEmployee);
      if (!choice) throw new ReviewSourceChanged();
      if (!employeeReviews.has(choice.id)) {
        let descriptor;
        try {
          descriptor = await employeeCall("unlock", choice.id);
        } catch (error) {
          if (error instanceof RequestError && error.statusCode === 403) {
            healthCheckIncomplete("Employee access needs a current qualifying sign-in");
            byId("health-employee-status").textContent = "Employee access could not be confirmed. Sign in again, then retry this review.";
            return;
          }
          throw error;
        }
        if (!active()) return;
        if (descriptor.unavailable || !descriptor.handle || !descriptor.scope ||
            !Number.isFinite(descriptor.until) || descriptor.until <= Date.now()) {
          healthCheckIncomplete("Employee access is unavailable or expired");
          byId("health-employee-status").textContent = "Employee access is unavailable. Check company access and sign in again.";
          return;
        }
        employeeReviews.set(choice.id, { id: choice.id, sourceId: "employee:" + choice.id,
          label: choice.label, handle: descriptor.handle, scope: descriptor.scope, until: descriptor.until });
      }
      unavailableEmployeeReviews.delete(choice.id);
    }
    includedEmployees = byId("health-employee").open ? [...employeeReviews.values()] : [];
    if (includedEmployees.length) {
      byId("health-employee-status").textContent = includedEmployees.length + " Employee " +
        (includedEmployees.length === 1 ? "vault" : "vaults") + " included in this review. " +
        "Each uses its original sign-in deadline.";
    }
    for (const includedEmployee of includedEmployees) {
      const secrets = new WeakMap();
      sources.push({
        id: includedEmployee.sourceId,
        verify: () => verifyEmployeeReview(includedEmployee),
        read: async () => {
          const rows = [];
          for (const row of includedEmployee.items ?? []) {
            if (!active() || employeeReviews.get(includedEmployee.id) !== includedEmployee ||
                Date.now() >= includedEmployee.until) {
              throw new ReviewSourceChanged();
            }
            let released;
            try {
              released = await employeeCall("read", includedEmployee.id, includedEmployee.handle,
                { item: row.id, generation: row.generation, revision: row.revision });
            } catch (error) {
              if (error instanceof RequestError && [403, 404, 409].includes(error.statusCode)) {
                throw new ReviewSourceChanged();
              }
              throw error;
            }
            if (!active() || employeeReviews.get(includedEmployee.id) !== includedEmployee) {
              throw new ReviewSourceChanged();
            }
            const value = await openWork(includedEmployee.scope, row.id, row.revision,
              released.sealed, released.key);
            if (typeof value?.title !== "string" || typeof value.password !== "string") {
              throw new ReviewSourceChanged();
            }
            const snapshot = { id: row.id, generation: row.generation, revision: row.revision,
              role: row.role, audience: row.audience,
              summary: { type: "login", title: value.title,
              website: value.website, username: value.username } };
            secrets.set(snapshot, value.password);
            rows.push(snapshot);
          }
          return rows;
        },
        revisions: async () => {
          try {
            return (await employeeCall("list", includedEmployee.id, includedEmployee.handle)).items;
          } catch (error) {
            if (error instanceof RequestError && [403, 404, 409].includes(error.statusCode)) {
              throw new ReviewSourceChanged();
            }
            throw error;
          }
        },
        revisionOf: employeeReviewRevision,
        open: entry => {
          if (employeeReviews.get(includedEmployee.id) !== includedEmployee || !secrets.has(entry)) {
            throw new ReviewSourceChanged();
          }
          const password = secrets.get(entry);
          secrets.delete(entry);
          return { password };
        },
      });
    }
    const sourceActive = () => active() &&
      includedSharedReviews.every(review => sharedReviews.get(review.id) === review &&
        byId("health-shared").open) &&
      includedEmployees.every(review => employeeReviews.get(review.id) === review &&
        byId("health-employee").open && Date.now() < review.until);
    ({ entries: snapshots, findings } = await inspectReviewSources(sources, catalog, sourceActive));
  } catch (error) {
    if (error instanceof ReviewSourceChanged) {
      for (const review of includedSharedReviews) {
        if (!await verifySharedReview(review).catch(() => false)) retireSharedReview(review);
      }
      for (const review of includedEmployees) {
        if (!await verifyEmployeeReview(review).catch(() => false)) retireEmployeeReview(review);
      }
    }
    handleHealthScanError(error, active);
    return;
  }
  if (!active()) return;
  if (!publishHealthScan(snapshots, findings, catalog, includedSharedReviews, includedEmployees)) return;
  if (includedSharedReviews.length && !sharedReviewTimer) sharedReviewTimer = setInterval(monitorSharedReview, 3000);
  if (includedEmployees.length && !employeeReviewTimer) employeeReviewTimer = setInterval(monitorEmployeeReview, 3000);
}, "Could not scan these logins.");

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
