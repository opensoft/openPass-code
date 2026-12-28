const tokenPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const receiptPattern = /^[A-Za-z0-9_-]{8,128}$/;
const pendingAndroid = new WeakMap();
const targetDatabaseName = "openpass-incident-target-v1";
const targetStoreName = "installation";

export const incidentNoticeTitle = "openPass";
export const incidentNoticeBody = "openPass has a security notice to review.";

export function incidentNoticeTag(token) {
  if (typeof token !== "string" || !tokenPattern.test(token)) {
    throw new TypeError("Invalid incident notification token");
  }
  return "openpass-security-" + token.toLowerCase();
}

// A readwrite IndexedDB transaction serializes competing tabs. The value is
// local to this browser profile and origin; it is not a vault or account ID.
export async function browserIncidentTargetId({ database = globalThis.indexedDB,
  newId = () => crypto.randomUUID() } = {}) {
  if (typeof database?.open !== "function") return null;
  const db = await new Promise((resolve, reject) => {
    const request = database.open(targetDatabaseName, 1);
    request.onupgradeneeded = () => request.result.createObjectStore(targetStoreName);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error ?? new Error("Notification storage unavailable"));
  });
  try {
    return await new Promise((resolve, reject) => {
      let target;
      let failure;
      const transaction = db.transaction(targetStoreName, "readwrite");
      const store = transaction.objectStore(targetStoreName);
      const request = store.get("browser");
      request.onsuccess = () => {
        if (typeof request.result === "string" && tokenPattern.test(request.result)) {
          target = request.result;
          return;
        }
        try {
          target = newId();
          if (typeof target !== "string" || !tokenPattern.test(target)) {
            throw new TypeError("Invalid browser notification target");
          }
          store.put(target, "browser");
        } catch (error) {
          failure = error;
          transaction.abort();
          reject(error);
        }
      };
      transaction.oncomplete = () => resolve(target);
      transaction.onabort = () => reject(failure ?? transaction.error ??
        new Error("Notification storage unavailable"));
    });
  } finally {
    db.close();
  }
}

export async function requestBrowserIncidentPermission(notification = globalThis.Notification) {
  if (!notification) return "unsupported";
  if (notification.permission === "granted") return "granted";
  if (notification.permission === "denied") return "denied";
  if (typeof notification.requestPermission !== "function") return "unsupported";
  const choice = await notification.requestPermission();
  return choice === "granted" ? "granted" : "denied";
}

function expectedBrowserWorker(registration, origin) {
  if (!registration?.active || typeof registration.showNotification !== "function" ||
      typeof origin !== "string") return false;
  try {
    const script = new URL(registration.active.scriptURL);
    return registration.scope === origin + "/" && script.origin === origin &&
      script.pathname === "/incident-worker.js" && !script.search;
  } catch { return false; }
}

export async function browserIncidentRegistration(serviceWorker = globalThis.navigator?.serviceWorker,
  origin = globalThis.location?.origin) {
  if (typeof serviceWorker?.getRegistration !== "function") return null;
  const registration = await serviceWorker.getRegistration("/");
  return expectedBrowserWorker(registration, origin) ? registration : null;
}

// Install only after the owner explicitly chooses browser alerts. This worker
// has no fetch or cache behavior and does not request notification permission.
export async function installBrowserIncidentWorker(serviceWorker = globalThis.navigator?.serviceWorker,
  origin = globalThis.location?.origin) {
  if (typeof serviceWorker?.register !== "function") return null;
  const registration = await serviceWorker.register("/incident-worker.js",
    { scope: "/", updateViaCache: "none" });
  if (!registration.active) {
    const worker = registration.installing ?? registration.waiting;
    if (!worker) return null;
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        worker.removeEventListener("statechange", changed);
        reject(new Error("Notification worker activation timed out"));
      }, 15_000);
      const finish = (result, error) => {
        clearTimeout(timer);
        worker.removeEventListener("statechange", changed);
        if (error) reject(error);
        else resolve(result);
      };
      const changed = () => {
        if (worker.state === "activated") {
          finish();
        } else if (worker.state === "redundant") {
          finish(null, new Error("Notification worker unavailable"));
        }
      };
      worker.addEventListener("statechange", changed);
      changed();
    });
  }
  return expectedBrowserWorker(registration, origin) ? registration : null;
}

// Call only after a fresh owner setting, source, scope and unlock check. The
// adapter receives an opaque tag and fixed text, never the protected finding.
export async function showBrowserIncidentNotice(token, { registration,
  notification = globalThis.Notification, active = () => true,
  allowed = () => false,
  newReceipt = () => crypto.randomUUID() } = {}) {
  const tag = incidentNoticeTag(token);
  if (!active() || !allowed()) return { state: "inactive" };
  if (notification?.permission !== "granted") return { state: "permission" };
  if (typeof registration?.showNotification !== "function") return { state: "unsupported" };
  await registration.showNotification(incidentNoticeTitle, {
    body: incidentNoticeBody, tag, renotify: false,
  });
  if (!active() || !allowed()) return { state: "unconfirmed" };
  const receipt = newReceipt();
  if (typeof receipt !== "string" || !receiptPattern.test(receipt)) {
    throw new TypeError("Invalid incident notification receipt");
  }
  return { state: "accepted", receipt };
}

function androidRequests(bridge) {
  let pending = pendingAndroid.get(bridge);
  if (pending) return pending;
  pending = new Map();
  bridge.onmessage = ({ data }) => {
    let reply;
    try { reply = JSON.parse(data); } catch { return; }
    const waiting = pending.get(reply?.request);
    if (!waiting) return;
    pending.delete(reply.request);
    clearTimeout(waiting.timer);
    waiting.resolve(reply);
  };
  pendingAndroid.set(bridge, pending);
  return pending;
}

async function androidRequest(bridge, action, token, active, timeoutMs) {
  if (!active()) return { state: "inactive" };
  if (!bridge || typeof bridge.postMessage !== "function") return { state: "unsupported" };
  const pending = androidRequests(bridge);
  const request = crypto.randomUUID();
  const reply = new Promise(resolve => {
    const timer = setTimeout(() => {
      pending.delete(request);
      resolve(null);
    }, timeoutMs);
    pending.set(request, { resolve, timer });
  });
  try { bridge.postMessage(JSON.stringify({ action, request, ...(token ? { token } : {}) })); }
  catch (error) {
    const waiting = pending.get(request);
    if (waiting) clearTimeout(waiting.timer);
    pending.delete(request);
    throw error;
  }
  const result = await reply;
  if (!active()) return { state: "unconfirmed" };
  if (!result || result.unavailable) return { state: "unavailable" };
  return result.value;
}

// Permission is requested only from an explicit owner action, never while a
// catalog refresh or background timer runs.
export async function requestAndroidIncidentPermission({ bridge = globalThis.openPassNotice,
  active = () => true } = {}) {
  const result = await androidRequest(bridge, "permission", null, active, 90_000);
  return result?.permission === "granted" ? "granted" :
    result?.permission === "denied" ? "denied" : result?.state ?? "unavailable";
}

// A notification tap checks the current OS setting without invoking the
// runtime permission dialog. Only the explicit owner opt-in uses "permission".
export async function androidIncidentPermissionStatus({ bridge = globalThis.openPassNotice,
  active = () => true } = {}) {
  const result = await androidRequest(bridge, "status", null, active, 10_000);
  return result?.permission === "granted" ? "granted" :
    result?.permission === "denied" ? "denied" : result?.state ?? "unavailable";
}

export async function androidIncidentTargetId({ bridge = globalThis.openPassNotice,
  active = () => true } = {}) {
  const result = await androidRequest(bridge, "target", null, active, 10_000);
  if (result?.state) return null;
  return typeof result?.target === "string" && tokenPattern.test(result.target) ?
    result.target : null;
}

export async function showAndroidIncidentNotice(token, { bridge = globalThis.openPassNotice,
  active = () => true, allowed = () => false } = {}) {
  incidentNoticeTag(token);
  const authorized = () => active() && allowed();
  const result = await androidRequest(bridge, "show", token, authorized, 10_000);
  if (result?.state) return result;
  if (typeof result?.receipt !== "string" || !receiptPattern.test(result.receipt)) {
    return { state: "unconfirmed" };
  }
  return { state: "accepted", receipt: result.receipt };
}
