import { checkoutFields, checkoutFieldsInPage } from "./checkout-fields.mjs";

import { loginFieldsInPage } from "./login-fields.mjs";
import { installVaultPopup, standaloneVaultOrigin as vaultOrigin } from "./vault-popup-worker.mjs";

const requestKey = "pendingCheckout";
const lifetimeMs = 120_000;
let queue = Promise.resolve();

function serialize(operation) {
  const result = queue.then(operation);
  queue = result.catch(() => {});
  return result;
}

export function beginCheckout(tab) {
  return serialize(() => openCheckout(tab));
}

async function openCheckout(tab) {
  if (!Number.isInteger(tab.id) || !tab.url) return false;
  const url = new URL(tab.url);
  if (url.protocol !== "https:" || url.origin === vaultOrigin) return false;
  const [document] = await chrome.scripting.executeScript({
    target: { tabId: tab.id },
    func: checkoutFieldsInPage,
    args: [url.origin, checkoutFields, null],
  });
  const fields = document?.result?.fields;
  if (!document?.documentId || !fields) return false;
  const [loginDocument] = await chrome.scripting.executeScript({
    target: { tabId: tab.id, documentIds: [document.documentId] },
    func: loginFieldsInPage,
    args: [url.origin],
  });
  const login = loginDocument?.result;
  if (login) fields[login.kind] = login.fields;
  if (!Object.values(fields).some(names => names.length)) return false;

  const nonce = crypto.randomUUID();
  const vaultTab = await chrome.tabs.create({ url: vaultOrigin + "/#checkout=" + nonce, windowId: tab.windowId });
  if (!Number.isInteger(vaultTab.id)) return false;
  try {
    // Messages from the new tab wait on the same queue until its authorization is stored.
    await chrome.storage.session.set({
      [requestKey]: { nonce, origin: url.origin, targetTab: tab.id, targetDocument: document.documentId,
        vaultTab: vaultTab.id, fields, login, expires: Date.now() + lifetimeMs },
    });
  } catch (error) {
    await chrome.tabs.remove(vaultTab.id).catch(() => {});
    throw error;
  }
  return true;
}

function requestFromVault(sender, request, nonce) {
  return request && request.nonce === nonce && request.expires > Date.now() &&
    sender.tab?.id === request.vaultTab && sender.frameId === 0 &&
    sender.origin === vaultOrigin && new URL(sender.url).pathname === "/";
}

function allowedValues(values, fields, login) {
  if (!values || typeof values !== "object" || Array.isArray(values)) return false;
  const entries = Object.entries(values);
  return entries.length > 0 && entries.every(([name, value]) =>
    fields.includes(name) && typeof value === "string" && value.length > 0 && value.length <= (login ? (name === "password" ? 400 : 240) : 200));
}

async function respond(message, sender) {
  const { [requestKey]: request } = await chrome.storage.session.get(requestKey);
  if (!requestFromVault(sender, request, message?.nonce)) return null;
  if (message.type === "describe") {
    const { origin, fields, login } = request;
    return login ? { origin, fields, login: { kind: login.kind, rules: login.rules } } : { origin, fields };
  }
  const login = Boolean(request.login && message.kind === request.login.kind);
  const capture = message.type === "capture" && login;
  const fill = message.type === "fill" && Object.hasOwn(request.fields, message.kind) &&
    allowedValues(message.values, request.fields[message.kind], login) &&
    (!login || Object.hasOwn(message.values, "password"));
  if (!capture && !fill) return null;

  // Consume the authorization before attempting to inject any values.
  await chrome.storage.session.remove(requestKey);
  const [document] = await chrome.scripting.executeScript({
    target: { tabId: request.targetTab, documentIds: [request.targetDocument] },
    func: login ? loginFieldsInPage : checkoutFieldsInPage,
    args: login
      ? [request.origin, { type: message.type, kind: message.kind, values: message.values }]
      : [request.origin, checkoutFields, { kind: message.kind, values: message.values }],
  });
  if (capture) return document?.result ?? null;
  if (!document?.result?.filled) return null;
  await chrome.tabs.update(request.targetTab, { active: true }).catch(() => {});
  return document.result;
}

installVaultPopup(vaultOrigin, beginCheckout);

chrome.runtime.onMessageExternal.addListener((message, sender, reply) => {
  void serialize(() => respond(message, sender)).then(reply, () => reply(null));
  return true;
});
