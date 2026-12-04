
const extensionId = "dagajpdnnddepkfecedkledlmihefcpa";
const vaultOrigin = "https://127.0.0.1:8443";
const storageKey = "openpass-checkout";
const fragment = /^#checkout=([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})$/;

export async function checkoutRequest(onExpired = () => {}) {
  if (location.origin !== vaultOrigin) return null;
  try {
    const nonce = fragment.exec(location.hash)?.[1];
    if (nonce) {
      sessionStorage.setItem(storageKey, nonce);
      history.replaceState(null, "", location.pathname + location.search);
    }
    const pending = nonce ?? sessionStorage.getItem(storageKey);
    if (!pending) return null;
    const description = await globalThis.chrome?.runtime?.sendMessage(extensionId, { type: "describe", nonce: pending });
    if (!description?.fields) {
      onExpired();
      clearCheckout();
      return null;
    }
    const url = new URL(description.origin);
    if (url.protocol !== "https:" || url.origin !== description.origin) return null;
    return { nonce: pending, origin: url.origin, fields: description.fields, login: description.login };
  } catch {
    return null;
  }
}

export function clearCheckout() {
  try {
    sessionStorage.removeItem(storageKey);
  } catch {
    // Disabling browser storage does not affect ordinary vault use.
  }
}

export async function sendCheckout(request, kind, secret) {
  const names = new Set(request.fields[kind]);
  const values = Object.fromEntries(Object.entries(secret).filter(([name, value]) => names.has(name) && value));
  if (!Object.keys(values).length) return null;
  clearCheckout();
  return globalThis.chrome.runtime.sendMessage(extensionId, { type: "fill", nonce: request.nonce, kind, values });
}


export function matchesLoginOrigin(website, origin) {
  try {
    const url = new URL(website);
    return url.protocol === "https:" && url.origin === origin && !url.username && !url.password;
  } catch {
    return false;
  }
}

export async function captureCheckout(request) {
  clearCheckout();
  return globalThis.chrome.runtime.sendMessage(extensionId, {
    type: "capture", nonce: request.nonce, kind: request.login.kind,
  });
}
