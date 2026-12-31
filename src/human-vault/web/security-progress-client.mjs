import { openSecurityProgress, sealSecurityProgress } from "./crypto.mjs";

// The server stores only the sealed ledger. Callers still need to recheck the
// current login revision and authority before displaying or acting on a row.
export function createSecurityProgressClient({ api, key, vaultId, emptyLedger }) {
  const path = "/v1/vault/" + encodeURIComponent(vaultId) + "/security-progress";

  async function read() {
    const saved = await api(path);
    if (saved === null) return { version: 0, ledger: emptyLedger() };
    if (!Number.isSafeInteger(saved?.version) || saved.version < 1) {
      throw new TypeError("Invalid security progress version");
    }
    return { version: saved.version,
      ledger: await openSecurityProgress(key, vaultId, saved) };
  }

  // A lost reply or version conflict is resolved by reading the original
  // write, never by blindly replaying it. Uncertain state earns no progress.
  async function commit(change) {
    const current = await read();
    const next = change(current.ledger);
    if (next === current.ledger) return { state: "unchanged", ...current };
    const version = current.version + 1;
    if (!Number.isSafeInteger(version)) throw new TypeError("Invalid security progress version");
    const sealed = await sealSecurityProgress(key, vaultId, version, next);
    try {
      const written = await api(path, { method: "PUT",
        payload: { expectedVersion: current.version, sealed } });
      if (written?.version === version) return { state: "confirmed", version, ledger: next };
    } catch {
      // A rejected write may have taken effect before its reply was lost.
    }
    let latest;
    try {
      latest = await api(path);
    } catch {
      return { state: "unresolved" };
    }
    if (latest?.version === version && JSON.stringify(latest.sealed) === JSON.stringify(sealed)) {
      return { state: "confirmed", version, ledger: next };
    }
    if (latest === null) return { state: "reconcile", version: 0, ledger: emptyLedger() };
    if (!Number.isSafeInteger(latest?.version) || latest.version < 1) {
      return { state: "unresolved" };
    }
    try {
      return { state: "reconcile", version: latest.version,
        ledger: await openSecurityProgress(key, vaultId, latest) };
    } catch {
      return { state: "unresolved" };
    }
  }

  return { read, commit };
}
