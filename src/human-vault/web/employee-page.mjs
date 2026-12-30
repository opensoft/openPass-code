import { employeeExtension } from "./employee-extension.mjs";
import { createVaultAutoLock } from "./vault-lock.mjs";
import { installSignOut } from "./vault-sign-out.mjs";
import { createVaultPicker } from "./vault-picker.mjs";
import { openEmployeeNoticeChoice, openWork, sealEmployeeNoticeChoice, sealWork } from "./employee-crypto.mjs";
import { emptyEmployeeNoticeChoice, employeeNoticeAllowed, setEmployeeNoticeTarget } from
  "./employee-notice-choice.mjs";
import { androidIncidentPermissionStatus, androidIncidentTargetId, browserIncidentTargetId,
  installBrowserIncidentWorker, requestAndroidIncidentPermission,
  requestBrowserIncidentPermission } from "./incident-notifications.mjs";
import { decideEmployeeIncidentInbox, paintScopedIncidentHistory, paintScopedIncidentTimeline, readEmployeeIncidentHistory,
  readEmployeeIncidentTimeline } from "./scoped-incident-history.mjs";
import { readEmployeeBreachCoverage, runManualEmployeeHibpAudit } from "./employee-hibp-audit.mjs";
import { canOpenEmployeeIncidentReview, deliverEmployeeIncidentNotice } from "./employee-incident-delivery.mjs";
import { clearIncidentReviewHint, incidentReviewHintPending } from "./incident-review-route.mjs";
import { scopedHibpAuditStatus } from "./hibp-audit.mjs";
import { accountAuditSessionBinding, accountHibpProgressMessage,
  clearAccountHibpProgress, creditHistoricalScheduledHibpScope, currentScheduledPersonalHead,
  pendingScheduledHibpScope, readAccountHibpProgress, recordAccountHibpScope } from
  "./account-hibp-progress.mjs";

const el = id => document.getElementById(id);
const company = new URLSearchParams(location.hash.slice(1)).get("company");
const status = message => { el("status").textContent = message; };
const channel = new BroadcastChannel("openpass-offline-vault");
let session, access, selection, attachment, timer, countdown, pending;
let accountAuditBinding;
let epoch = 0;
let busy = false;
let recovery = false;
let listing = "";
let incidentAuditController;
const noticeDeliveryRunning = new WeakSet();
const autoLock = createVaultAutoLock(reason => {
  if (reason === "expired") {
    lock("Employee access expired. Unsaved changes were cleared. Sign in again, then choose your company.");
    el("sign-in-again").focus();
  } else {
    lock("Employee locked. Check your sign-in before reopening.");
  }
});
const fields = ["title", "website", "username", "password"];
const reason = () => el("reason").value;
const recipient = () => el("kind").value + ":" + el("target").value.trim();
const ref = () => ({ item: selection.id, generation: selection.generation });
const audience = grants => grants.map(g => g.recipient + " (" + g.role + ")").join(", ") || "No additional grants";

async function api(path, data, keepalive = false) {
  const headers = {};
  if (session) headers["X-CSRF-Token"] = session.csrf;
  if (data) headers["Content-Type"] = "application/json";
  const response = await fetch(path, { method: data ? "POST" : "GET", headers, keepalive,
    body: data && JSON.stringify(data), cache: "no-store", redirect: "error", signal: AbortSignal.timeout(10_000) });
  if (!response.ok) throw new Error(String(response.status));
  return response.json();
}

const call = (action, details = {}) =>
  api("/v1/employee/" + action, { company, handle: access?.handle, details }, action === "lock");

const extension = employeeExtension({
  call, lock, invalidate: failed,
  snapshot() {
    const account = session?.account;
    const allowed = access && !access.unavailable && !recovery && autoLock.check() &&
      !document.querySelector("dialog[open]") && el("editor").hidden && !busy;
    return { account: account?.username || account?.subject, company: el("destination").textContent && company,
      access: allowed ? access : undefined, listing };
  },
  navigate({ type, item }) {
    if (!session || busy) return false;
    if (type === "choose-vault") el("vaults-button").click();
    else if (item === "sign-out") el("sign-out").click();
    else return false;
    return true;
  },
  reveal(row) {
    const index = JSON.parse(listing).findIndex(entry => entry.id === row.id);
    const button = el("records").children[index];
    if (!button) return false;
    button.click();
    button.focus();
    return true;
  },
  async saved(active) {
    await refresh(active, "Saved company login.");
  },
});

const directory = createVaultPicker({
  api,
  onError: failed,
  switchVault(id) {
    lock("");
    if (id === null) location.assign("/");
    else if (id.startsWith("employee:")) location.assign("/employee/#company=" + encodeURIComponent(id.slice(9)));
    else location.assign("/shared/#vault=" + encodeURIComponent(id));
  },
});
el("vaults-button").onclick = () => {
  if (!session || busy || !autoLock.check()) return;
  el("vaults-view").showModal();
  void directory.load("employee:" + company);
};

function clearEditor() {
  attachment = undefined;
  el("editor").reset();
  el("editor-company").textContent = el("editor-purpose").textContent = "";
  el("editor").hidden = true;
  el("password").type = "password";
  el("reveal").textContent = "Show password";
  el("download").hidden = true;
  el("download").textContent = "";
  el("audience").textContent = "";
}

function clearSelection() {
  selection = pending = undefined;
  clearEditor();
  el("confirm").close();
  el("confirm-heading").textContent = "Confirm action";
  el("effect").textContent = "";
  el("target").value = "";
  el("kind").selectedIndex = el("role").selectedIndex = 0;
  el("summary").textContent = "";
  el("heading").textContent = "Choose a work login";
  el("inspect").hidden = el("access").hidden = true;
  el("revision").replaceChildren();
  el("batch").open = false;
  el("others").replaceChildren();
  for (const node of el("records").children) node.removeAttribute("aria-current");
}

// A display of the existing grant, never a new five-minute lease. Keep ticking
// text out of live regions and announce only the change to the last minute.
function renderAccessTime() {
  if (!access || !autoLock.check()) return;
  const seconds = Math.max(0, Math.ceil((access.until - Date.now()) / 1000));
  const time = Math.floor(seconds / 60) + ":" + String(seconds % 60).padStart(2, "0");
  for (const id of ["access-left", "editor-left", "save-left", "review-left"]) el(id).textContent = time;
  el("renew-editor").hidden = seconds > 60;
  const warning = seconds <= 60 ? "One minute or less left. Unsaved changes will be cleared when access expires." : "";
  for (const id of ["access-warning", "save-warning", "review-warning"]) {
    if (el(id).textContent !== warning) el(id).textContent = warning;
  }
}

// Android sign-in must originate on the home page to use the app's Auth Tab.
if (globalThis.openPassDevice) {
  for (const id of ["sign-in-link", "sign-in-again"]) el(id).href = "/#employee-sign-in";
}
el("renew").onclick = el("renew-editor").onclick = () => {
  if (access && autoLock.check()) el("renew-dialog").showModal();
};
el("keep-working").onclick = () => el("renew-dialog").close();
el("continue-sign-in").onclick = () => {
  if (!access || !autoLock.check()) return;
  lock("Employee locked.");
  location.replace(el("sign-in-again").href);
};

function lock(message) {
  epoch++;
  el("security-review-company").disabled = true;
  incidentAuditController?.abort();
  incidentAuditController = undefined;
  directory.clear();
  el("vaults-view").close();
  if (access && session) void call("lock").catch(() => {});
  access = undefined;
  extension.reset();
  listing = "";
  recovery = false;
  clearInterval(timer);
  clearInterval(countdown);
  el("renew-dialog").close();
  for (const node of document.querySelectorAll('[role="timer"], .time-warning')) node.textContent = "";
  autoLock.stop();
  clearSelection();
  el("records").replaceChildren();
  el("incident-history").replaceChildren();
  el("incident-audit-status").textContent = "";
  el("employee-notice-status").textContent = "";
  el("employee-notice-on").hidden = el("employee-notice-off").hidden = true;
  el("incidents").open = false;
  el("work").hidden = el("lock").hidden = true;
  el("locked").hidden = !session;
  el("admin").hidden = true;
  el("leaver").value = el("reason").value = "";
  el("admin").querySelector("details").open = false;
  el("inventory").disabled = el("depart").disabled = true;
  status(message);
}

function signedOut() {
  clearAccountHibpProgress();
  accountAuditBinding = undefined;
  session = undefined;
  lock("");
  el("security-review-return").hidden = true;
  el("vaults-button").hidden = el("sign-out").hidden = true;
  el("sign-in").hidden = false;
  el("destination").textContent = el("ownership").textContent = "";
  el("company").textContent = "Employee vault";
}

function failed(error) {
  if (error.message === "401") return signedOut();
  if (error.message === "409") return lock("Access or the item changed. Reopen Employee to review the latest version.");
  if (error.message === "403") return lock("Access could not be confirmed. Sign in again or check your company permissions.");
  lock("Employee is locked. Check your connection and company recovery service before retrying.");
}

async function run(operation) {
  if (busy || !session || !autoLock.check()) return;
  const start = epoch;
  const active = () => start === epoch && autoLock.check() && Boolean(session);
  busy = true;
  el("security-review-company").disabled = true;
  el("work").inert = true;
  try {
    await operation(active);
  } catch (error) {
    if (active()) failed(error);
  } finally {
    el("work").inert = false;
    busy = false;
    el("security-review-company").disabled = !currentNoticeAccess(access);
    if (start === epoch && access) extension.reset(!recovery && !access.unavailable);
  }
}

function review(title, text, confirm) {
  el("confirm-heading").textContent = title;
  el("effect").textContent = text;
  pending = confirm;
  el("confirm").showModal();
}

el("cancel").onclick = () => el("confirm").close();
el("confirm").onclose = () => { if (!el("confirm").open) pending = undefined; };
el("accept").onclick = () => {
  const confirm = pending;
  pending = undefined;
  el("confirm").close();
  if (confirm && access) void run(confirm);
};

function select(row, button) {
  clearSelection();
  selection = row;
  button.setAttribute("aria-current", "true");
  const authority = row.grants ? " Custody " + (row.holder ?? "unassigned") + ". " + audience(row.grants) + "." : "";
  el("heading").textContent = "Work login · " + row.id.slice(-8);
  el("summary").textContent = "Revision " + row.revision + " · " + row.role + "." + authority +
    (row.rotate ? " Access changed. Review this credential for rotation." : "");
  el("inspect").hidden = false;
  el("read").textContent = recovery ? "Recover selected revision" : "Open login";
  for (let i = row.revision; i >= 1; i--) el("revision").add(new Option(String(i), String(i)));
  el("access").hidden = !recovery && row.role !== "custodian";
  el("preview").hidden = !recovery;
  el("sharing").hidden = recovery;
  el("batch").hidden = !recovery;
  if (recovery) {
    for (const other of JSON.parse(listing)) {
      if (other.id === row.id) continue;
      const label = document.createElement("label");
      const box = document.createElement("input");
      box.type = "checkbox";
      box.value = JSON.stringify({ item: other.id, generation: other.generation });
      label.append(box, other.id.slice(-8) + " · " + (other.holder ?? "Needs custody"));
      el("others").append(label);
    }
    el("batch").hidden = !el("others").childElementCount;
  }
}

function show(items) {
  clearSelection();
  el("incident-history").replaceChildren();
  listing = JSON.stringify(items);
  el("list-heading").textContent = recovery ? "Company inventory" : "My access";
  el("records").replaceChildren();
  if (!items.length) el("records").textContent = "No work logins here yet.";
  for (const row of items) {
    const button = document.createElement("button");
    button.textContent = (row.holder === null ? "Needs custody" : row.role) + " · " + row.id.slice(-8) + " · v" + row.revision;
    button.onclick = () => select(row, button);
    el("records").append(button);
  }
}

const list = () => recovery ? call("inventory", { reason: reason() }) : call("list");

async function refresh(active, message) {
  const { items } = await list();
  if (!active()) return;
  show(items);
  extension.reset(!recovery && !access.unavailable);
  status(message);
  if (!el("work").hidden) void showEmployeeNoticeChoice(active);
}

const currentNoticeAccess = current => access === current && !current?.unavailable &&
  !recovery && !el("work").hidden && autoLock.check();

async function employeeNoticeTarget(active) {
  const android = Boolean(globalThis.openPassNotice);
  const id = android ? await androidIncidentTargetId({ active }) : await browserIncidentTargetId();
  return active() && id ? { id, channel: android ? "android" : "browser" } : null;
}

async function readEmployeeNoticeChoice(current, active) {
  const row = await call("noticechoice");
  if (!active() || !currentNoticeAccess(current)) return;
  if (!row) return { version: 0, choice: emptyEmployeeNoticeChoice() };
  const choice = await openEmployeeNoticeChoice(current.scope, current.principal,
    row.version, row.sealed, row.key);
  return active() && currentNoticeAccess(current) ? { version: row.version, choice } : undefined;
}

// A scoped Employee page cannot decrypt Personal's policy. Its same-session
// navigation receipt was created while Personal was unlocked and opted in; the
// current Personal head and the scoped write transaction check that version.
async function currentEmployeeMonitoringVersion(active) {
  const run = accountAuditBinding && readAccountHibpProgress(accountAuditBinding);
  const personal = run?.scopes.find(scope => scope.kind === "personal");
  if (!run?.scheduledPolicyVersion || !personal ||
      !run.checked.some(scope => scope.kind === "personal" && scope.id === personal.id)) return null;
  const head = await api("/v1/vault/" + encodeURIComponent(personal.id) +
    "/breach-monitoring/head");
  if (!active()) return null;
  return currentScheduledPersonalHead(head, run.scheduledPolicyVersion)
    ? run.scheduledPolicyVersion : null;
}

async function deliverCurrentEmployeeNotice(current, active) {
  if (!currentNoticeAccess(current) || !active() || noticeDeliveryRunning.has(current)) return;
  noticeDeliveryRunning.add(current);
  try {
    const target = await employeeNoticeTarget(active);
    if (!target || !active() || !currentNoticeAccess(current)) return;
    const outcome = await deliverEmployeeIncidentNotice({ call, access: current, target,
      active: () => active() && currentNoticeAccess(current),
      policyGate: () => currentEmployeeMonitoringVersion(active) });
    if (active() && currentNoticeAccess(current) && outcome?.state === "unconfirmed") {
      el("employee-notice-status").textContent =
        "Device notice delivery could not be confirmed. Review company incident history while Employee is open.";
    }
  } catch {
    if (active() && currentNoticeAccess(current)) {
      el("employee-notice-status").textContent =
        "Device notice delivery is unavailable. Review company incident history and retry after a full check.";
    }
  } finally {
    noticeDeliveryRunning.delete(current);
  }
}

async function showEmployeeNoticeChoice(active) {
  const current = access;
  const output = el("employee-notice-status");
  const on = el("employee-notice-on");
  const off = el("employee-notice-off");
  on.hidden = off.hidden = true;
  if (!currentNoticeAccess(current)) return;
  if (!JSON.parse(listing || "[]").length) {
    output.textContent = "Device notices need at least one currently accessible company login.";
    return;
  }
  output.textContent = "Checking this installation's company notice choice…";
  try {
    const target = await employeeNoticeTarget(active);
    if (!active() || !currentNoticeAccess(current)) return;
    if (!target) {
      output.textContent = "Device notices are unavailable on this installation.";
      return;
    }
    const saved = await readEmployeeNoticeChoice(current, active);
    if (!saved) return;
    const allowed = employeeNoticeAllowed(saved.choice, target);
    on.hidden = allowed;
    off.hidden = !allowed;
    if (!allowed) {
      output.textContent = "Device notices are off for this company. Turning them on requests notification permission.";
      return;
    }
    const permission = target.channel === "android"
      ? await androidIncidentPermissionStatus({ active }) : globalThis.Notification?.permission;
    if (!active() || !currentNoticeAccess(current)) return;
    output.textContent = permission === "granted" ?
      "Generic security notices are enabled for this company on this installation." :
      "The company choice is on, but device notification permission is unavailable. Turn it off or restore permission in device settings.";
  } catch (error) {
    if (!active() || !currentNoticeAccess(current)) return;
    if (["401", "403", "409"].includes(error?.message)) failed(error);
    else output.textContent = "Could not check this installation's company notice choice. Retry while Employee is open.";
  }
}

el("employee-notice-on").onclick = () => run(async active => {
  const current = access;
  if (!currentNoticeAccess(current)) return;
  // Request permission in the click's user activation, before any service or
  // target-storage await. The background audit never requests OS permission.
  const android = Boolean(globalThis.openPassNotice);
  const permission = android ? requestAndroidIncidentPermission({ active }) :
    requestBrowserIncidentPermission();
  let granted;
  try { granted = await permission; }
  catch { granted = "unavailable"; }
  if (!active() || !currentNoticeAccess(current)) return;
  const output = el("employee-notice-status");
  if (granted !== "granted") {
    output.textContent = "Notification permission was not granted. Company device notices remain off.";
    return;
  }
  const target = await employeeNoticeTarget(active);
  if (!active() || !currentNoticeAccess(current)) return;
  if (!target) {
    output.textContent = "Could not identify this installation. Company device notices remain off.";
    return;
  }
  if (!android) {
    try {
      if (!(await installBrowserIncidentWorker())) {
        output.textContent = "Could not prepare browser notifications. Company device notices remain off.";
        return;
      }
    } catch {
      if (active()) output.textContent = "Could not prepare browser notifications. Company device notices remain off.";
      return;
    }
  }
  if (!active() || !currentNoticeAccess(current)) return;
  const before = await readEmployeeNoticeChoice(current, active);
  if (!before) return;
  const choice = setEmployeeNoticeTarget(before.choice, target, true);
  const sealed = await sealEmployeeNoticeChoice(current, before.version + 1, choice);
  if (!active() || !currentNoticeAccess(current)) return;
  const saved = await call("noticewrite", { expectedVersion: before.version, sealed });
  if (!active() || !currentNoticeAccess(current)) return;
  if (saved?.version !== before.version + 1) throw new TypeError("Company notice choice changed");
  await showEmployeeNoticeChoice(active);
  await deliverCurrentEmployeeNotice(current, active);
});

el("employee-notice-off").onclick = () => run(async active => {
  const current = access;
  if (!currentNoticeAccess(current)) return;
  const target = await employeeNoticeTarget(active);
  if (!active() || !currentNoticeAccess(current) || !target) return;
  const before = await readEmployeeNoticeChoice(current, active);
  if (!before) return;
  const choice = setEmployeeNoticeTarget(before.choice, target, false);
  const sealed = await sealEmployeeNoticeChoice(current, before.version + 1, choice);
  if (!active() || !currentNoticeAccess(current)) return;
  const saved = await call("noticewrite", { expectedVersion: before.version, sealed });
  if (!active() || !currentNoticeAccess(current)) return;
  if (saved?.version !== before.version + 1) throw new TypeError("Company notice choice changed");
  await showEmployeeNoticeChoice(active);
});

async function auditEmployeeScope(active, scheduled) {
  const current = access;
  if (!current || recovery || current.unavailable) {
    el("incident-audit-status").textContent =
      "Open your ordinary company access to check editable work logins.";
    return;
  }
  const controller = new AbortController();
  incidentAuditController = controller;
  el("incident-audit-status").textContent = scheduled
    ? "Continuing the scheduled company check. No all-clear is available yet."
    : "Checking current company logins. No all-clear is available yet.";
  try {
    if (scheduled) {
      const policy = await api("/v1/vault/" + encodeURIComponent(scheduled.personalId) +
        "/breach-monitoring/head");
      if (!active() || access !== current) return;
      if (!currentScheduledPersonalHead(policy, scheduled.version)) {
        el("incident-audit-status").textContent =
          "Scheduled check stopped because Personal monitoring settings changed or its saved-login scope is stale. Return to Personal before retrying.";
        return;
      }
    }
    const result = await runManualEmployeeHibpAudit({ call, access: current,
      active: () => active() && access === current && !recovery, signal: controller.signal,
      expectedMonitoringVersion: scheduled?.version });
    if (!active() || access !== current || !result) return;
    let message = scopedHibpAuditStatus(result, "company");
    if (accountAuditBinding && readAccountHibpProgress(accountAuditBinding)) {
      const scope = { kind: "employee", id: company };
      try {
        const { stale, version, coverage } = await readEmployeeBreachCoverage(call, current);
        const head = await call("coveragehead");
        if (!active() || access !== current) return;
        const progress = recordAccountHibpScope(accountAuditBinding, scope,
          !stale && version === result.coverageVersion && head.version === version
            ? coverage.lastAudit : null, head);
        message += accountHibpProgressMessage(progress.run);
        if (progress.catalogChanged) message +=
          " The public catalog changed. Return to Personal and run a full audit, then recheck this company and other pending scopes.";
      } catch {
        const progress = recordAccountHibpScope(accountAuditBinding, scope, null, null);
        message += accountHibpProgressMessage(progress.run);
      }
    }
    if (active() && access === current) el("incident-audit-status").textContent = message;
    if (active() && access === current) await deliverCurrentEmployeeNotice(current, active);
  } catch (error) {
    if (!active() || access !== current) return;
    if (scheduled && error?.message === "409") {
      el("incident-audit-status").textContent =
        "Scheduled check stopped because monitoring settings or company access changed. Return to Personal, then retry while unlocked.";
      return;
    }
    if (error?.message === "401" || error?.message === "403" || error?.message === "409" ||
        error?.message === "Employee login access changed during audit") throw error;
    el("incident-audit-status").textContent =
      "The breach check did not finish. No all-clear is available. Check your connection and retry.";
  } finally {
    if (incidentAuditController === controller) incidentAuditController = undefined;
  }
}

el("audit-incidents").onclick = () => run(active => auditEmployeeScope(active));

async function loadEmployeeIncidentHistory(active, finalGate) {
  const current = access;
  if (!current || !current.scope) return;
  el("incident-history").replaceChildren();
  let history = await readEmployeeIncidentHistory(call, current.scope,
    () => active() && access === current);
  if (!active() || access !== current || !history) return;
  const latest = await call("incidentlist");
  if (!active() || access !== current) return;
  if (!Array.isArray(latest?.cases)) throw new TypeError("Invalid current incident scope");
  const permitted = new Set(latest.cases.map(row => `${row.id}:${row.item}:${row.version}`));
  history = history.filter(row => permitted.has(`${row.id}:${row.item}:${row.version}`));
  if (finalGate && !await finalGate()) return false;
  if (!active() || access !== current) return false;
  const writable = new Set(JSON.parse(listing || "[]")
    .filter(row => ["editor", "custodian"].includes(row.role)).map(row => row.id));
  const render = () => paintScopedIncidentHistory(el("incident-history"), history,
    (entry, target, button) => void run(async timelineActive => {
      const timeline = await readEmployeeIncidentTimeline(call, current.scope, entry,
        () => timelineActive() && access === current && target.isConnected);
      if (timelineActive() && access === current && target.isConnected && timeline) {
        const after = await call("incidentlist");
        if (timelineActive() && access === current && target.isConnected &&
            Array.isArray(after?.cases) && after.cases.some(row => row.id === entry.id &&
              row.item === entry.item && row.version === entry.version)) {
          paintScopedIncidentTimeline(target, timeline);
          button.disabled = true;
        }
      }
    }),
    (entry, decision) => void run(async decisionActive => {
      if (!decisionActive() || access !== current) return;
      const updated = await decideEmployeeIncidentInbox(call, current, entry, decision,
        () => decisionActive() && access === current);
      if (!decisionActive() || access !== current || !updated) return;
      history = history.map(row => row.id === updated.id ? updated : row);
      render();
      status("Incident decision saved in this company.");
    }), entry => writable.has(entry.item));
  render();
  return true;
}

el("load-incidents").onclick = () => run(loadEmployeeIncidentHistory);

el("security-review-dismiss").onclick = () => {
  clearIncidentReviewHint();
  el("security-review-return").hidden = true;
};

el("security-review-company").onclick = () => run(async active => {
  const current = access;
  if (el("security-review-return").hidden) return;
  if (!incidentReviewHintPending()) {
    el("security-review-return").hidden = true;
    status("This security notice expired. Run a fresh incident check in this company.");
    return;
  }
  if (!currentNoticeAccess(current)) {
    status("Unlock Employee, then choose this company to check the security notice.");
    return;
  }
  const unavailable = "This company notice could not be opened. Check current access and run a fresh incident check.";
  try {
    const target = await employeeNoticeTarget(active);
    if (!target || !active() || !currentNoticeAccess(current)) return;
    const allowed = await canOpenEmployeeIncidentReview({ call, access: current, target,
      active: () => active() && currentNoticeAccess(current),
      policyGate: () => currentEmployeeMonitoringVersion(active) });
    if (!active() || !currentNoticeAccess(current)) return;
    clearIncidentReviewHint();
    el("security-review-return").hidden = true;
    if (!allowed) { status(unavailable); return; }
    const opened = await loadEmployeeIncidentHistory(active, () =>
      canOpenEmployeeIncidentReview({ call, access: current, target,
        active: () => active() && currentNoticeAccess(current),
        policyGate: () => currentEmployeeMonitoringVersion(active) }));
    if (opened && active() && currentNoticeAccess(current)) {
      el("incidents").open = true;
      el("load-incidents").focus();
      status("Company incident history opened after checking current access.");
    } else if (active() && currentNoticeAccess(current)) status(unavailable);
  } catch (error) {
    if (!active() || !currentNoticeAccess(current)) return;
    if (["401", "403", "409"].includes(error?.message)) throw error;
    clearIncidentReviewHint();
    el("security-review-return").hidden = true;
    status(unavailable);
  }
});

async function monitor() {
  if (!access || busy || !autoLock.check()) return;
  const start = epoch;
  const snapshot = listing;
  const mode = recovery;
  try {
    const { items } = await list();
    if (start === epoch && mode === recovery && snapshot === listing && JSON.stringify(items) !== snapshot) {
      lock("Company access or an item changed. Reopen Employee.");
    }
  } catch (error) {
    if (start === epoch) failed(error);
  }
}

el("unlock").onclick = () => run(async active => {
  const descriptor = await call("unlock");
  if (!active()) return;
  access = descriptor;
  if (!autoLock.setAccessDeadline(access.until)) return;
  autoLock.start();
  el("new").disabled = Boolean(access.unavailable);
  await refresh(active, access.unavailable
    ? "The current company key is unavailable. New saves are blocked. You can still remove access."
    : "Employee unlocked.");
  if (!active()) return;
  el("admin").hidden = !access.superAdmin;
  el("locked").hidden = true;
  el("lock").hidden = el("work").hidden = false;
  timer = setInterval(monitor, 15_000);
  countdown = setInterval(renderAccessTime, 1000);
  renderAccessTime();
  if (!access.unavailable) {
    try {
      const { stale, coverage } = await readEmployeeBreachCoverage(call, descriptor);
      if (!active() || access !== descriptor) return;
      const run = accountAuditBinding && readAccountHibpProgress(accountAuditBinding);
      if (run?.scheduledPolicyVersion && run.scopes.some(scope =>
        scope.kind === "employee" && scope.id === company)) {
        let head = null;
        try { head = await call("coveragehead"); }
        catch { /* An unavailable company head cannot credit prior coverage. */ }
        let personalHead = null;
        try {
          const personal = run.scopes.find(scope => scope.kind === "personal");
          personalHead = await api("/v1/vault/" + encodeURIComponent(personal.id) +
            "/breach-monitoring/head");
        } catch { /* A changed or unavailable Personal policy cannot credit this company. */ }
        if (!active() || access !== descriptor) return;
        creditHistoricalScheduledHibpScope(accountAuditBinding, { kind: "employee", id: company },
          stale ? null : coverage.lastAudit, head, personalHead);
      }
      el("incident-audit-status").textContent = stale
        ? "Company access changed since the last audit. Its previous coverage is unavailable; run a new check."
        : coverage.lastAudit
          ? `Historical audit ${coverage.lastAudit.complete ? "completed" : "incomplete"} at ` +
            `${coverage.lastAudit.at}. ${coverage.lastAudit.covered} eligible logins checked. ` +
            `Covered domains: ${coverage.lastAudit.coveredDomains.join(", ") || "none"}. ` +
            "Current scope status is unknown until you run a new check."
          : "No full audit recorded for this company access.";
      el("incident-audit-status").textContent += accountHibpProgressMessage(
        accountAuditBinding && readAccountHibpProgress(accountAuditBinding));
    } catch {
      if (active() && access === descriptor) el("incident-audit-status").textContent =
        "Previous company audit status unavailable. Employee remains open; retry when connected.";
    }
  }
  const scheduled = accountAuditBinding &&
    pendingScheduledHibpScope(accountAuditBinding, { kind: "employee", id: company });
  if (scheduled) setTimeout(() => {
    if (access === descriptor && !el("work").hidden && !document.hidden) {
      void run(active => auditEmployeeScope(active, scheduled));
    }
  }, 0);
  void showEmployeeNoticeChoice(active);
  if (!scheduled) setTimeout(() => {
    if (access === descriptor && !el("work").hidden && !document.hidden) {
      void run(deliveryActive => deliverCurrentEmployeeNotice(descriptor, deliveryActive));
    }
  }, 0);
});
el("lock").onclick = () => lock("Employee locked.");
el("mine").onclick = () => run(async active => {
  recovery = false;
  await refresh(active, "Your authorized work logins.");
});
el("reason").onchange = () => {
  el("inventory").disabled = el("depart").disabled = !reason();
  if (recovery) el("mine").click();
};
el("inventory").onclick = () => run(async active => {
  recovery = true;
  await refresh(active, "Inventory access recorded. Select an item for recovery or transfer.");
});

function editor(value, writable) {
  clearEditor();
  for (const name of fields) {
    el(name).value = value[name] ?? "";
    el(name).readOnly = !writable;
  }
  attachment = value.attachment;
  el("download").hidden = !attachment;
  el("download").textContent = attachment ? "Download " + attachment.name : "";
  el("write").hidden = !writable;
  el("editor-purpose").textContent = writable ? "Save to Employee" : "Viewing Employee";
  el("editor-company").textContent = company;
  el("editor").hidden = false;
  el("audience").textContent = "Save to Employee at " + company + ". " +
    (selection ? "Existing permissions stay in effect." : "Only you have ordinary access.") +
    " Company Super Admins can recover and transfer this login.";
}

el("new").onclick = () => {
  clearSelection();
  el("heading").textContent = "New work login";
  editor({}, true);
  el("title").focus();
};
el("revision").onchange = clearEditor;
el("read").onclick = () => {
  const revision = Number(el("revision").value);
  const details = { ...ref(), revision };
  const read = async active => {
    const result = recovery ? await call("recover", { ...details, reason: reason() }) : await call("read", details);
    if (!active()) return;
    const value = await openWork(access.scope, details.item, revision, result.sealed, result.key);
    if (active()) editor(value, !access.unavailable && !recovery && selection.role !== "viewer" && revision === selection.revision);
  };
  if (recovery) review("Recover this revision?", "This reveals the login and its attachment to you and records a recovery event.", read);
  else void run(read);
};
el("reveal").onclick = () => {
  const reveal = el("password").type === "password";
  el("password").type = reveal ? "text" : "password";
  el("reveal").textContent = reveal ? "Hide password" : "Show password";
};
el("download").onclick = () => {
  if (!attachment || !autoLock.check()) return;
  const data = Uint8Array.from(atob(attachment.data), c => c.codePointAt(0));
  const link = document.createElement("a");
  link.download = attachment.name;
  link.href = URL.createObjectURL(new Blob([data], { type: "application/octet-stream" }));
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
};

async function upload(file) {
  if (!file) return attachment ?? null;
  const bytes = new Uint8Array(await file.arrayBuffer());
  let value = "";
  for (let i = 0; i < bytes.length; i += 16384) value += String.fromCodePoint(...bytes.subarray(i, i + 16384));
  return { name: file.name, data: btoa(value) };
}

el("editor").onsubmit = event => {
  event.preventDefault();
  if (el("write").hidden || !access) return;
  const file = el("attachment").files[0];
  if (file?.size > 1048576) return status("Choose a file no larger than 1 MiB.");
  const target = selection ? ref() : { item: crypto.randomUUID(), generation: 0 };
  const revision = (selection?.revision ?? 0) + 1;
  const value = Object.fromEntries(fields.map(name => [name, el(name).value]));
  review("Save to " + company + "?", el("audience").textContent, async active => {
    value.attachment = await upload(file);
    if (!active()) return;
    const sealed = await sealWork(access, target.item, revision, value);
    if (!active()) return;
    await call("save", { ...target, sealed });
    if (active()) await refresh(active, "Saved company login at revision " + revision + ".");
  });
};

el("preview").onclick = () => run(async active => {
  clearEditor();
  const items = [ref(), ...Array.from(el("others").querySelectorAll(":checked"), box => JSON.parse(box.value))];
  if (items.length > 20) return status("Choose up to 20 items at a time.");
  const changes = [];
  const descriptions = [];
  for (const target of items) {
    const input = { ...target, recipient: recipient(), reason: reason() };
    const preview = await call("preview", input);
    if (!active()) return;
    changes.push({ ...input, proof: preview.proof, operation: crypto.randomUUID() });
    descriptions.push(target.item.slice(-8) + " · From " + (preview.previous ?? "recovery queue") +
      " to " + preview.recipient + ". New custodians with access will be " + preview.audience.join(", ") +
      ". Retained access · " + audience(preview.retained) + ".");
  }
  review("Transfer custody?", descriptions.join("\n\n") + "\n\nOwnership stays with " + company + ".",
    current => commitTransfers(changes, current));
});
async function commitTransfers(changes, active) {
  const results = [];
  for (const change of changes) {
    if (!active()) return;
    const prefix = change.item.slice(-8) + " · ";
    try {
      await call("transfer", change);
      results.push(prefix + "Custody transferred.");
    } catch (error) {
      if (error.message !== "409") throw error;
      results.push(prefix + "Unchanged. Review a new preview.");
    }
  }
  if (active()) await refresh(active, results.join(" ") + " Review transferred credentials for rotation.");
}

el("grant").onclick = () => {
  const grant = { ...ref(), recipient: recipient(), role: el("role").value };
  review("Change work access?", company + " · " + grant.recipient + " · " + grant.role, async active => {
    await call("grant", grant);
    if (active()) await refresh(active, "Work access updated.");
  });
};
el("depart").onclick = () => {
  const removal = { subject: el("leaver").value.trim(), reason: reason() };
  if (!removal.subject) return status("Enter the employee ID.");
  review("Remove " + removal.subject + " from " + company + "?",
    "This ends their company access immediately. Work stays in the company recovery queue until reassigned.", async active => {
      await call("depart", removal);
      if (!active()) return;
      el("leaver").value = "";
      recovery = true;
      await refresh(active, "Member removed. Review unassigned work.");
    });
};

window.addEventListener("offline", () => lock("Employee is locked while offline."));
window.addEventListener("pagehide", () => lock(""));
window.addEventListener("hashchange", () => { lock(""); location.reload(); });
const openSession = installSignOut({
  channel, sessionProof: () => session?.csrf, clear: signedOut, request: () => api("/v1/sign-out", {}, true),
});
await openSession(() => api("/v1/session"), async (active, initial) => {
  if (!active()) return;
  session = initial;
  accountAuditBinding = await accountAuditSessionBinding(initial).catch(() => undefined);
  if (!active()) return;
  const { businesses } = await api("/v1/vault-directory");
  if (!active()) return;
  el("vaults-button").hidden = el("sign-out").hidden = false;
  if (!businesses.some(row => row.id === company && row.employee)) {
    status("Employee is unavailable. Go to Personal and choose an authorized vault.");
    return;
  }
  el("company").textContent = company + " · Employee";
  el("destination").textContent = "Company · " + company;
  el("ownership").textContent = company + " owns these logins. Its authorized Super Admins can recover and transfer them.";
  el("locked").hidden = false;
  el("security-review-return").hidden = !incidentReviewHintPending();
  extension.reset();
}, signedOut);
