import { openIncidentRecord } from "./crypto.mjs";
import { employeeIncidentVault, openWorkIncident } from "./employee-crypto.mjs";
import { incidentView } from "./incident-response.mjs";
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

// Only the currently unlocked view receives these nodes. Callers clear the
// container on lock, company/vault switch and any access-check failure.
export function paintScopedIncidentHistory(container, history, loadTimeline) {
  const rows = history.map(entry => {
    const item = document.createElement("li");
    const title = document.createElement("strong");
    title.textContent = entry.view.report.host;
    const detail = document.createElement("span");
    detail.textContent = " · Reported " + entry.view.report.reportedOn + " · " + entry.view.status +
      " · Potentially affected saved login" +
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
