const byId = id => document.getElementById(id);
const fields = {
  "managed-vaults": "managedVaults",
  "shared-reads": "sharedReads",
  "shared-writes": "sharedWrites",
  "denied-access": "deniedSharedAccess",
  "directory-suspensions": "directorySuspensions",
};
const changes = typeof BroadcastChannel === "function" ? new BroadcastChannel("openpass-offline-vault") : null;
let session, pending, timer, expiry, signingOut;

function clear(message = "") {
  byId("report").hidden = true;
  for (const id of ["organization", "period", ...Object.keys(fields)]) byId(id).textContent = "";
  byId("status").textContent = message;
}

function discard(message) {
  pending?.abort();
  pending = undefined;
  clear(message);
}

function stop(message, signIn = false) {
  const focused = document.activeElement === byId("refresh");
  clearInterval(timer);
  clearTimeout(expiry);
  timer = undefined;
  session = undefined;
  discard(message);
  byId("refresh").hidden = true;
  byId("sign-in").hidden = !signIn;
  if (focused && signIn) byId("sign-in").querySelector("a").focus();
}

function expire() {
  stop("Your session ended. Sign in again.", true);
}

function checkExpiry() {
  if (session && Date.now() >= session.expires) expire();
}

async function read(path, signal) {
  const headers = session ? { "X-CSRF-Token": session.csrf } : {};
  const response = await fetch(path, { headers, cache: "no-store", redirect: "error", signal });
  if (!response.ok) throw Object.assign(new Error("Report unavailable"), { status: response.status });
  return response.json();
}

function bindSession({ organizationAdmin, csrf, expires }) {
  if (!organizationAdmin) return stop("Reports are unavailable for this account.");
  if (!csrf || !Number.isSafeInteger(expires) || expires <= Date.now()) return expire();
  session = { csrf, expires };
  expiry = setTimeout(expire, expires - Date.now());
}

function show(report) {
  byId("organization").textContent = report.organization;
  byId("period").textContent = "Activity for the seven days ending " + new Date(report.through).toLocaleString();
  for (const [id, key] of Object.entries(fields)) byId(id).textContent = report[key];
  byId("status").textContent = "";
  byId("report").hidden = false;
}

async function refresh() {
  checkExpiry();
  if (!timer || pending) return;
  const request = new AbortController();
  pending = request;
  const signal = AbortSignal.any([request.signal, AbortSignal.timeout(5000)]);
  try {
    if (!session) {
      const current = await read("/v1/session", signal);
      signal.throwIfAborted();
      bindSession(current);
      if (!session) return;
    }
    const report = await read("/v1/organization/reports", signal);
    checkExpiry();
    signal.throwIfAborted();
    show(report);
  } catch (error) {
    if (request.signal.aborted) return;
    if (error.status === 401) stop("Sign in to view your organization's reports.", true);
    else if (error.status === 403 || error.status === 423) stop("Reports are unavailable for this account.");
    else clear("Unable to load the report.");
  } finally {
    if (pending === request) pending = undefined;
  }
}

byId("refresh").onclick = () => { void refresh(); };
changes?.addEventListener("message", ({ data }) => {
  if (signingOut && data?.type === "sign-out-result" && data.id === signingOut) {
    signingOut = undefined;
    byId("status").textContent = data.result === "confirmed"
      ? "Signed out of openPass." : "Report closed. Check the other tab for the sign-out result.";
  }
  if (!timer) return;
  if (data === "sign-out" || data?.type === "sign-out-start") {
    signingOut = data.id;
    stop("Report closed following a sign-out request.", true);
  } else if (data === "session-opened") {
    // Another tab may have replaced the cookie. Keep the original proof for this read.
    discard();
    void refresh();
  }
});
window.addEventListener("focus", checkExpiry);
document.addEventListener("visibilitychange", checkExpiry);
window.addEventListener("pageshow", () => {
  byId("refresh").hidden = false;
  timer = setInterval(refresh, 30_000);
  void refresh();
});
window.addEventListener("pagehide", () => {
  signingOut = undefined;
  stop();
});
