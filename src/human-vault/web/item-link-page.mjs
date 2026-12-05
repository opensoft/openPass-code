import { openItemLink } from "./crypto.mjs";
import { createVaultAutoLock } from "./vault-lock.mjs";

const byId = id => document.getElementById(id);
const status = text => { byId("status").textContent = text; };
const fragment = /^#([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})\.([A-Za-z0-9_-]{43})$/;
let link = fragment.exec(location.hash);
if (location.hash || location.search) history.replaceState(null, "", "/share/");

const changes = new BroadcastChannel("openpass-offline-vault");
let epoch = 0;
let busy = false;
let recheck;
let expiration;
const autoLock = createVaultAutoLock(reason => hide(reason === "background"
  ? "Shared login hidden in the background." : "Shared login hidden after inactivity."));

function hide(message = "") {
  epoch++;
  autoLock.stop();
  clearTimeout(expiration);
  clearInterval(recheck);
  for (const id of ["title", "username", "website", "password"]) byId(id).textContent = "";
  byId("detail").hidden = true;
  byId("open").hidden = !link;
  status(message);
}

function invalidate(message) {
  link = null;
  hide(message);
}

async function fetchJson(path, options = {}) {
  const response = await fetch(path, { cache: "no-store", redirect: "error", signal: AbortSignal.timeout(5000), ...options });
  return { code: response.status, value: response.ok ? await response.json() : null };
}

function pathFor(id) {
  return "/v1/item-links/" + encodeURIComponent(id);
}

function unavailable() {
  hide("This link is unavailable for your account. It may have expired or been revoked.");
}

async function verifyOpen(started, id) {
  let result;
  try {
    result = await fetchJson(pathFor(id));
  } catch {
    if (epoch === started) hide("Shared login hidden because access could not be confirmed.");
    return;
  }
  if (epoch === started && result.code !== 200) unavailable();
}

byId("open").onclick = async () => {
  if (busy || !link) return;
  const started = epoch;
  const [, id, code] = link;
  busy = true;
  status("");
  try {
    const session = await fetchJson("/v1/session");
    if (started !== epoch) return;
    if (session.code === 401) {
      byId("sign-in").hidden = false;
      status("Sign in with the receiving account, then return to this tab.");
      return;
    }
    if (session.code !== 200) return unavailable();
    byId("sign-in").hidden = true;
    const began = performance.now();
    const delivery = await fetchJson(pathFor(id) + "/open", {
      method: "POST", headers: { "Content-Type": "application/json", "X-CSRF-Token": session.value.csrf }, body: "{}",
    });
    if (started !== epoch) return;
    if (delivery.code !== 200) return unavailable();
    const { remainingMs, sealed } = delivery.value;
    const shared = await openItemLink(id, code, sealed);
    if (started !== epoch) return;
    const remaining = Math.min(remainingMs - (performance.now() - began), session.value.expires - Date.now());
    if (remaining <= 0) return unavailable();
    for (const field of ["title", "username", "website", "password"]) byId(field).textContent = shared[field];
    byId("detail").hidden = false;
    byId("open").hidden = true;
    byId("title").focus();
    autoLock.start();
    expiration = setTimeout(unavailable, remaining);
    recheck = setInterval(() => { void verifyOpen(started, id); }, 15_000);
  } catch {
    if (started === epoch) hide("Could not open the shared login. Check the original link and your connection.");
  } finally {
    busy = false;
  }
};

byId("hide").onclick = () => {
  hide("Shared login hidden.");
  byId("open").focus();
};
changes.onmessage = event => {
  if (event.data === "sign-out") invalidate("Signed out. Reopen the original link to try again.");
};
window.addEventListener("offline", () => hide("Shared login hidden while disconnected."));
window.addEventListener("pagehide", () => invalidate(""));
document.addEventListener("visibilitychange", () => {
  if (!document.hidden && link && !byId("detail").hidden) void verifyOpen(epoch, link[1]);
});
if (!link) invalidate("Open the complete link provided by the sender.");
