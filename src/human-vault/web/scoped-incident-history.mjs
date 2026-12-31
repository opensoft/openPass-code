import { openIncidentRecord, sealIncidentRecord } from "./crypto.mjs";
import { employeeIncidentVault, openWorkIncident, sealWorkIncident } from "./employee-crypto.mjs";
import { changeIncidentInbox, incidentView } from "./incident-response.mjs";
import { readIncidentTimeline } from "./incident-history-client.mjs";

const validRows = rows => Array.isArray(rows) && rows.length <= 128;
const validId = value => typeof value === "string" &&
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(value);

function scopedCase(row, record, vaultId) {
  if (record.vaultId !== vaultId || record.matches.some(match => match.itemId !== row.item) ||
      [...record.actions, ...record.history].some(step => step.itemId && step.itemId !== row.item)) {
    throw new TypeError("Incident belongs to another item or vault");
  }
  const view = incidentView(record, vaultId, true);
  if (!view || view.locked) throw new TypeError("Invalid incident history scope");
  return { id: row.id, item: row.item, version: row.version, record, view };
}

function checkedRow(row) {
  if (!row || !validId(row.id) || !validId(row.item) ||
      !Number.isSafeInteger(row.version) || row.version < 1 || !row.sealed) {
    throw new TypeError("Invalid incident history row");
  }
}

export async function readSharedIncidentHistory(api, key, vaultId, path, active) {
  if (!active()) return;
  const rows = await api(path + "/incidents");
  if (!active()) return;
  if (!validRows(rows)) throw new TypeError("Invalid incident history list");
  const history = [];
  for (const row of rows) {
    checkedRow(row);
    const record = await openIncidentRecord(key, vaultId, row.id, row.version, row.sealed);
    if (!active()) return;
    history.push(scopedCase(row, record, vaultId));
  }
  return history.sort((a, b) => b.view.report.reportedOn.localeCompare(a.view.report.reportedOn));
}

export async function readEmployeeIncidentHistory(call, scope, active) {
  if (!active()) return;
  const response = await call("incidentlist");
  if (!active()) return;
  if (!validRows(response?.cases)) throw new TypeError("Invalid Employee incident history list");
  const history = [];
  for (const row of response.cases) {
    checkedRow(row);
    if (!row.key) throw new TypeError("Missing Employee incident key");
    const record = await openWorkIncident(scope, row.item, row.id, row.version, row.sealed, row.key);
    if (!active()) return;
    history.push(scopedCase(row, record, employeeIncidentVault(scope, row.item)));
  }
  return history.sort((a, b) => b.view.report.reportedOn.localeCompare(a.view.report.reportedOn));
}

export async function readSharedIncidentTimeline(api, key, vaultId, path, current, active) {
  if (!active()) return;
  if (!current || current.record?.vaultId !== vaultId) throw new TypeError("Invalid shared incident timeline scope");
  return readIncidentTimeline(current, active,
    after => api(path + "/incidents/" + current.id + "/revisions/" + after),
    async row => {
      const record = await openIncidentRecord(key, vaultId, current.id, row.version, row.sealed);
      scopedCase({ ...row, id: current.id, item: current.item }, record, vaultId);
      return record;
    });
}

export async function readEmployeeIncidentTimeline(call, scope, current, active) {
  if (!active()) return;
  const vaultId = employeeIncidentVault(scope, current?.item);
  if (!current || current.record?.vaultId !== vaultId) throw new TypeError("Invalid Employee incident timeline scope");
  const { items } = await call("list");
  if (!active()) return;
  const selected = Array.isArray(items) && items.find(item => item.id === current.item);
  if (!selected || !Number.isSafeInteger(selected.generation)) {
    throw new TypeError("Employee incident item is no longer in the current grant");
  }
  return readIncidentTimeline(current, active,
    after => call("incidentpage", { item: current.item, generation: selected.generation,
      case: current.id, after }),
    async row => {
      if (!row.key) throw new TypeError("Missing Employee incident revision key");
      const record = await openWorkIncident(scope, current.item, current.id, row.version, row.sealed, row.key);
      scopedCase({ ...row, id: current.id, item: current.item }, record, vaultId);
      return record;
    });
}

function currentMatch(record, item) {
  return record.matches.some(match => match.itemId === item.id &&
    match.itemVersion === item.version && match.relationship === "affected");
}

// Recheck membership, key generation and the exact affected item before a
// versioned write. A stale view or a prior notification cannot authorize it.
export async function decideSharedIncidentInbox(api, vault, path, current, decision, active) {
  if (!active()) return;
  if (!vault || current?.record?.vaultId !== vault.id ||
      !["owner", "manager", "editor"].includes(vault.role)) {
    throw new TypeError("Incident writer is no longer in this vault");
  }
  const latest = await api(path);
  if (!active()) return;
  if (latest.keyGeneration !== vault.keyGeneration || latest.rotationRequired ||
      !["owner", "manager", "editor"].includes(latest.role) ||
      latest.audience?.version !== vault.audience?.version) {
    throw new TypeError("Shared incident access changed");
  }
  const items = await api(path + "/items");
  if (!active()) return;
  const item = Array.isArray(items) && items.find(row => row.id === current.item);
  if (!item || !currentMatch(current.record, item)) {
    throw new TypeError("Affected shared login changed");
  }
  const record = changeIncidentInbox(current.record, decision);
  const version = current.version + 1;
  const sealed = await sealIncidentRecord(vault.key, vault.id, current.id, version, record);
  if (!active()) return;
  const result = await api(path + "/incidents/" + current.id, "PUT", {
    item: current.item, expectedItemVersion: item.version, keyGeneration: latest.keyGeneration,
    ...(latest.audience && { audienceVersion: latest.audience.version }),
    expectedVersion: current.version, sealed,
  });
  if (!active()) return;
  if (result?.version !== version) throw new TypeError("Incident history version changed");
  return scopedCase({ ...current, version }, record, vault.id);
}

export async function decideEmployeeIncidentInbox(call, access, current, decision, active) {
  if (!active()) return;
  if (!access?.scope || !current?.item) {
    throw new TypeError("Incident writer is no longer in this company");
  }
  const vaultId = employeeIncidentVault(access.scope, current.item);
  if (current.record?.vaultId !== vaultId) throw new TypeError("Incident writer is no longer in this company");
  const { items } = await call("list");
  if (!active()) return;
  const item = Array.isArray(items) && items.find(row => row.id === current.item);
  if (!item || !["editor", "custodian"].includes(item.role) ||
      !currentMatch(current.record, { ...item, version: item.revision })) {
    throw new TypeError("Affected Employee login or grant changed");
  }
  const record = changeIncidentInbox(current.record, decision);
  const version = current.version + 1;
  const sealed = await sealWorkIncident(access, current.item, current.id, version, record);
  if (!active()) return;
  const result = await call("incidentwrite", { item: current.item, generation: item.generation,
    case: current.id, expectedVersion: current.version, expectedItemRevision: item.revision,
    audience: item.audience, sealed });
  if (!active()) return;
  if (result?.version !== version) throw new TypeError("Employee incident history version changed");
  return scopedCase({ ...current, version }, record, vaultId);
}

// Only the currently unlocked view receives these nodes. Callers clear the
// container on lock, company/vault switch and any access-check failure.
export function paintScopedIncidentHistory(container, history, loadTimeline, decide, canDecide = () => true) {
  const rows = history.map(entry => {
    const item = document.createElement("li");
    const title = document.createElement("strong");
    title.textContent = entry.view.report.host;
    const detail = document.createElement("span");
    detail.textContent = " · Reported " + entry.view.report.reportedOn + " · " + entry.view.status +
      (entry.view.status === "no-current-match" ?
        " · No saved login currently matches this report; earlier response work remains in this vault" :
        " · Potentially affected saved login") +
      (entry.view.sourceHold ? " · Source needs review" : "");
    item.append(title, detail);
    if (loadTimeline) {
      const button = document.createElement("button");
      button.type = "button";
      button.textContent = "Load source updates";
      const timeline = document.createElement("div");
      button.onclick = () => loadTimeline(entry, timeline, button);
      item.append(button, timeline);
    }
    if (decide && canDecide(entry)) {
      const choices = entry.view.inbox.dismissed ? [["Reopen report", "reopen"]] :
        [["Dismiss report", "dismiss"]];
      if (!entry.view.inbox.read) choices.unshift(["Mark report read", "read"]);
      for (const [label, kind] of choices) {
        const button = document.createElement("button");
        button.type = "button";
        button.textContent = label;
        button.onclick = () => decide(entry, { kind });
        item.append(button);
      }
    }
    return item;
  });
  container.replaceChildren(...rows);
  if (!rows.length) container.textContent = "No incident history in this vault.";
}

export function paintScopedIncidentTimeline(container, result) {
  const list = document.createElement("ol");
  list.setAttribute("aria-label", "Source update history");
  list.replaceChildren(...result.events.map(event => {
    const item = document.createElement("li");
    item.textContent = event.observedAt.slice(0, 10) + ": " + event.kind +
      " — revision " + (event.revision ?? "unknown") + ", categories " +
      (event.types.length ? event.types.join(", ") : "none") +
      (event.reason ? ", reason " + event.reason.replaceAll("-", " ") : "") + ".";
    return item;
  }));
  const note = document.createElement("p");
  note.textContent = result.complete ? "Complete source update history for this incident." :
    "Earlier source updates are unavailable in this record. The current report remains available.";
  container.replaceChildren(list, note);
}
