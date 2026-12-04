const byId = id => document.getElementById(id);
const fields = {
  "managed-vaults": "managedVaults",
  "shared-reads": "sharedReads",
  "shared-writes": "sharedWrites",
  "denied-access": "deniedSharedAccess",
  "directory-suspensions": "directorySuspensions",
};
const changes = new BroadcastChannel("openpass-offline-vault");
let pending, timer;

function clear(message = "", signIn = false) {
  byId("report").hidden = true;
  for (const id of ["organization", "period", ...Object.keys(fields)]) byId(id).textContent = "";
  byId("sign-in").hidden = !signIn;
  byId("status").textContent = message;
}

async function refresh() {
  if (pending) return;
  const request = new AbortController();
  pending = request;
  try {
    const signal = AbortSignal.any([request.signal, AbortSignal.timeout(5000)]);
    const response = await fetch("/v1/organization/reports", { cache: "no-store", redirect: "error", signal });
    if (response.status === 401) return clear("Sign in to view your organization's reports.", true);
    if (response.status === 403 || response.status === 423) return clear("Reports are unavailable for this account.");
    if (!response.ok) throw new Error("Report unavailable");
    const report = await response.json();
    signal.throwIfAborted();
    byId("organization").textContent = report.organization;
    byId("period").textContent = "Activity for the seven days ending " + new Date(report.through).toLocaleString();
    for (const [id, key] of Object.entries(fields)) byId(id).textContent = report[key];
    byId("sign-in").hidden = true;
    byId("status").textContent = "";
    byId("report").hidden = false;
  } catch {
    if (!request.signal.aborted) clear("Unable to load the report.");
  } finally {
    if (pending === request) pending = undefined;
  }
}

function stop() {
  pending?.abort();
  pending = undefined;
  clearInterval(timer);
}

byId("refresh").onclick = () => { void refresh(); };
changes.onmessage = event => {
  if (event.data !== "sign-out") return;
  stop();
  clear("Signed out of openPass.", true);
};
window.addEventListener("pageshow", () => {
  void refresh();
  timer = setInterval(refresh, 30_000);
});
window.addEventListener("pagehide", () => {
  stop();
  clear();
});
