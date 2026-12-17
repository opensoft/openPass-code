import { suspendOfflineUnlock } from "./offline-cache.mjs";

const messages = {
  confirmed: "Signed out of openPass.",
  remote: "The vault is locked. The server did not confirm sign-out.",
  local: "The vault is locked. Offline browser storage could not be checked.",
  unknown: "The vault is locked. Sign-out could not be confirmed.",
};

export function installSignOut({ channel, request, clear, sessionProof }) {
  const byId = id => document.getElementById(id);
  let opening = true;
  let notices = 0;

  // The message is a prompt to check the cookie, never an authority to open
  // a vault. Keep the proof, account identity and item data inside this tab.
  async function stillCurrent(proof) {
    try {
      const response = await fetch("/v1/session", {
        headers: { "X-CSRF-Token": proof }, cache: "no-store", redirect: "error",
        signal: AbortSignal.timeout(5000),
      });
      if (response.ok && (await response.json()).csrf === proof) return true;
    } catch {
      // A view with uncertain ownership must close without signing out its replacement.
    }
    if (!pending && (opening || sessionProof() === proof)) {
      opening = false;
      clear();
      byId("status").textContent = "This tab could not confirm its session. Reload to check the current account.";
    }
    return false;
  }
  let pending;
  let timeout;

  function begin(id) {
    opening = false;
    pending = id;
    clear();
    byId("sign-in").hidden = true;
    byId("status").textContent = "Signing out of openPass.";
    byId("main").focus();
    // A closing tab may never send its result. Restore navigation without claiming success.
    timeout = setTimeout(() => finish(id, "unknown"), 20_000);
  }

  function finish(id, result) {
    if (!pending || pending !== id) return;
    clearTimeout(timeout);
    pending = undefined;
    byId("status").textContent = Object.hasOwn(messages, result) ? messages[result] : messages.unknown;
    byId("sign-in").hidden = false;
    byId("sign-in-link").focus();
  }

  channel?.addEventListener("message", ({ data }) => {
    if (data === "session-opened") {
      notices++;
      const proof = sessionProof();
      if (proof) void stillCurrent(proof);
    } else if (data?.type === "sign-out-result") {
      finish(data.id, data.result);
    } else if ((opening || sessionProof()) && !pending) {
      if (data?.type === "sign-out-start" && typeof data.id === "string" && data.id) {
        begin(data.id);
      } else if (data === "sign-out") {
        // Older tabs only announce that sign-out started.
        opening = false;
        clear();
        byId("status").textContent = "Vault locked following a sign-out request in another tab.";
        byId("sign-in-link").focus();
      }
    }
  });

  byId("sign-out").onclick = async () => {
    if (pending || !sessionProof()) return;
    const id = crypto.randomUUID();
    const response = request();
    begin(id);
    channel?.postMessage({ type: "sign-out-start", id });
    // Retain the existing signal for offline, organization, link and other open views.
    channel?.postMessage("sign-out");
    const [remote, local] = await Promise.allSettled([response, suspendOfflineUnlock()]);
    if (local.status === "fulfilled" && local.value) channel?.postMessage("lock");
    let result = "confirmed";
    if (local.status === "rejected" && remote.status === "rejected") result = "unknown";
    else if (local.status === "rejected") result = "local";
    else if (remote.status === "rejected") result = "remote";
    finish(id, result);
    channel?.postMessage({ type: "sign-out-result", id, result });
  };

  // A sign-out in another tab can invalidate any stage of initial session loading.
  return async function openSession(readSession, load, failed) {
    try {
      const initial = await readSession();
      // Another sign-in may have raced the initial response itself.
      while (opening && notices) {
        notices = 0;
        if (!await stillCurrent(initial.csrf)) return;
      }
      if (!opening) return;
      channel?.postMessage("session-opened");
      await load(() => opening, initial);
    } catch (error) {
      if (opening) failed(error);
    } finally {
      opening = false;
    }
  };
}
