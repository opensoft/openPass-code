
const databaseName = "openpass-offline-v1";
const storeName = "vault";
const profileKey = "personal";
export const offlineWindowMs = 24 * 60 * 60 * 1000;

let database;
function openDatabase() {
  database ??= new Promise((resolve, reject) => {
    const request = indexedDB.open(databaseName, 1);
    request.onupgradeneeded = () => request.result.createObjectStore(storeName);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
  return database;
}

async function transaction(mode, operation) {
  const db = await openDatabase();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(storeName, mode);
    const request = operation(tx.objectStore(storeName));
    tx.oncomplete = () => resolve(request.result);
    tx.onabort = () => reject(tx.error ?? request.error);
  });
}

export const readOffline = () => transaction("readonly", store => store.get(profileKey));
export const saveOffline = snapshot => transaction("readwrite", store => store.put(snapshot, profileKey));
export const removeOffline = () => transaction("readwrite", store => store.delete(profileKey));
export const offlineExclusive = operation => navigator.locks.request(databaseName, operation);



export function travelPolicyFromDenial(response) {
  if (response.status !== 423) return undefined;
  const value = response.headers.get("x-openpass-travel-generation");
  const generation = Number(value);
  if (!value || !/^\d+$/.test(value) || !Number.isSafeInteger(generation) || generation < 1) return undefined;
  return { restricted: true, generation, vaultId: response.headers.get("x-openpass-travel-vault") };
}

export function travelExcludes(snapshot, policy) {
  return Boolean(snapshot && policy?.vaultId === snapshot.vault.id &&
    (policy.restricted || (snapshot.travelGeneration ?? 0) < policy.generation));
}

export async function purgeTravelCopy(policy) {
  if (!policy?.vaultId || (!policy.restricted && policy.generation === 0)) return false;
  if (!navigator.locks) throw new Error("Offline browser storage is unavailable");
  return offlineExclusive(async () => {
    if (!travelExcludes(await readOffline(), policy)) return false;
    await removeOffline();
    return true;
  });
}

export async function suspendOfflineUnlock() {
  if (!navigator.locks) return false;
  return offlineExclusive(async () => {
    const snapshot = await readOffline();
    if (!Number.isSafeInteger(snapshot?.checkedAt)) return false;
    snapshot.checkedAt = null;
    await saveOffline(snapshot);
    return true;
  });
}

export function canUnlockOffline(snapshot, now = Date.now()) {
  return Boolean(snapshot?.device?.id && snapshot.device.proof) &&
    Number.isSafeInteger(snapshot.checkedAt) && now >= snapshot.checkedAt &&
    now - snapshot.checkedAt < offlineWindowMs;
}

export async function installOfflineShell() {
  const registration = await navigator.serviceWorker.register("/offline-worker.js", {
    scope: "/offline/", updateViaCache: "none",
  });
  if (registration.active) return;
  const worker = registration.installing ?? registration.waiting;
  if (!worker) throw new Error("Offline app could not be installed.");
  await new Promise((resolve, reject) => {
    const check = () => {
      if (worker.state === "activating" || worker.state === "activated") {
        worker.removeEventListener("statechange", check);
        resolve();
      } else if (worker.state === "redundant") {
        worker.removeEventListener("statechange", check);
        reject(new Error("Offline app could not be installed."));
      }
    };
    worker.addEventListener("statechange", check);
    check();
  });
}
