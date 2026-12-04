import { loginFieldsInPage } from "./login-fields.mjs";

const approvalKey = "loginPromptOrigins";
const offerMs = 90000;
const noForm = "The form or vault changed. Return to the populated login page and start again.";
const origins = new Map();
const offers = new Map();
const vaults = new Map();
let serial = Promise.resolve();

function queue(task) {
  const result = serial.then(task);
  serial = result.catch(() => {});
  return result;
}

function link(url) {
  try {
    const value = new URL(url);
    return value.protocol === "https:" && !value.username && !value.password ? value : null;
  } catch { return null; }
}

const pattern = url => "https://" + url.hostname + "/*";

async function allowed(origin) {
  const url = link(origin);
  return Boolean(url && origins.has(origin) && await chrome.permissions.contains({ origins: [pattern(url)] }));
}

async function scriptRegistration() {
  const id = "approved-login-prompts";
  const matches = [...new Set(origins.values())];
  const [registered] = await chrome.scripting.getRegisteredContentScripts({ ids: [id] });
  if (!matches.length) {
    if (registered) await chrome.scripting.unregisterContentScripts({ ids: [id] });
    return;
  }
  if (registered) await chrome.scripting.updateContentScripts([{ id, matches }]);
  else await chrome.scripting.registerContentScripts([{ id, matches, js: ["site-offer.js"], persistAcrossSessions: true }]);
}

async function setBadge() {
  const unlocked = getVault()?.state?.mode === "unlocked";
  await Promise.all([
    chrome.action.setBadgeText({ text: unlocked ? "ON" : "" }),
    chrome.action.setBadgeBackgroundColor({ color: unlocked ? "#157347" : "#53565a" }),
    chrome.action.setTitle({ title: unlocked ? "openPass · Vault unlocked" : "openPass · Vault locked or signed out" }),
  ]).catch(() => {});
}

function getVault() {
  const sessions = [...vaults.values()].filter(vault => vault.state);
  return sessions.find(vault => vault.state.mode === "unlocked") ??
    sessions.find(vault => vault.state.mode === "locked") ?? sessions[0];
}

function discard(tabId) {
  if (!offers.delete(tabId)) return;
  void chrome.tabs.sendMessage(tabId, { type: "hide-login-offer" }).catch(() => {});
}

function refreshBadges() {
  void setBadge();
  const token = getVault()?.state?.token;
  for (const [tabId, offer] of offers) if (token !== offer.token) discard(tabId);
}

function vaultCall(vault, type, data = {}) {
  if (!vault) return Promise.resolve(null);
  const id = crypto.randomUUID();
  return new Promise(resolve => {
    const timeout = setTimeout(() => {
      vault.pending.delete(id);
      resolve(null);
    }, type === "state" ? 1200 : 10000);
    vault.pending.set(id, result => { clearTimeout(timeout); resolve(result); });
    try { vault.port.postMessage({ id, type, ...data }); }
    catch { vault.pending.get(id)?.(null); vault.pending.delete(id); }
  });
}

async function freshVault(vault = getVault()) {
  if (!vault) return null;
  const state = await vaultCall(vault, "state");
  if (!vaults.has(vault.port)) return null;
  vault.state = state;
  refreshBadges();
  return state ? vault : null;
}

function connectVault(port) {
  const vault = { port, state: null, pending: new Map() };
  vaults.set(port, vault);
  port.onMessage.addListener(message => {
    if (Object.hasOwn(message, "state")) {
      vault.state = message.state;
      refreshBadges();
    } else {
      vault.pending.get(message.id)?.(message.result);
      vault.pending.delete(message.id);
    }
  });
  port.onDisconnect.addListener(() => {
    vaults.delete(port);
    for (const finish of vault.pending.values()) finish(null);
    vault.pending.clear();
    refreshBadges();
  });
  void freshVault(vault);
}

async function activeTab() {
  const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  return tab;
}

async function currentOffer(tab, origin) {
  const offer = offers.get(tab?.id);
  if (!offer) return null;
  if (offer.origin === origin && offer.expires > Date.now() && await allowed(origin)) return offer;
  discard(tab.id);
  return null;
}

async function inspect(offer, type) {
  const [result] = await chrome.scripting.executeScript({
    target: { tabId: offer.tab, documentIds: [offer.document] },
    func: loginFieldsInPage,
    args: [offer.origin, { type, offerId: offer.form }],
  }).catch(() => []);
  return result?.result ?? null;
}

async function signal(sender) {
  const url = link(sender.url);
  if (sender.frameId !== 0 || !sender.documentId || !Number.isInteger(sender.tab?.id) || !url ||
      sender.origin !== url.origin || !await allowed(url.origin)) return false;
  const tab = sender.tab.id;
  const offer = { tab, origin: url.origin, document: sender.documentId, expires: Date.now() + offerMs };
  const vault = await freshVault();
  const token = vault?.state?.token;
  if (!token || !await allowed(url.origin)) return false;
  offer.token = token;
  offer.form = await inspect(offer, "offer");
  if (!offer.form) return false;
  const previous = offers.get(tab);
  offers.set(tab, offer);
  setTimeout(() => {
    if (offers.get(tab) === offer) discard(tab);
  }, offerMs);
  return previous?.document !== offer.document || previous.form !== offer.form;
}

async function changeApproval(url, enable, tabId) {
  const host = pattern(url);
  if (enable) {
    if (!await chrome.permissions.contains({ origins: [host] })) throw new Error("Chrome site access is required.");
    origins.set(url.origin, host);
  } else origins.delete(url.origin);
  await chrome.storage.local.set({ [approvalKey]: [...origins.keys()] });
  if (!enable && ![...origins.values()].includes(host)) await chrome.permissions.remove({ origins: [host] });
  await scriptRegistration();
  if (enable) {
    await chrome.scripting.executeScript({ target: { tabId }, files: ["site-offer.js"] }).catch(() => {});
  } else {
    for (const [id, offer] of offers) if (offer.origin === url.origin) discard(id);
  }
}

function asError(message) { return { error: message }; }

function connectPopup(port, vaultOrigin, beginCheckout) {
  let review;
  let closed = false;

  async function dispatch(message) {
    const tab = await activeTab();
    const url = link(tab?.url);
    const site = url?.origin !== vaultOrigin && url;
    const origin = site?.origin;

    if (message.type === "approve" && origin === message.origin) {
      await changeApproval(site, message.approved === true, tab.id);
      if (!message.approved) review = undefined;
      return {};
    }
    if (message.type === "manual") {
      if (site && await beginCheckout(tab)) return {};
      return asError("Open a supported HTTPS login or checkout form and try again.");
    }
    if (message.type === "dismiss") {
      review = undefined;
      discard(tab?.id);
      return {};
    }

    const vault = await freshVault(message.type === "save" ? review?.vault : undefined);
    const state = vault?.state?.mode ?? "signedOut";
    if (message.type === "open") {
      const signIn = message.signIn === true && state === "signedOut";
      const target = vaultOrigin + (signIn ? "/auth/login" : "/");
      const vaultTab = vault?.port.sender.tab;
      if (!vaultTab) await chrome.tabs.create({ url: target });
      else {
        await chrome.tabs.update(vaultTab.id, signIn ? { active: true, url: target } : { active: true });
        await chrome.windows.update(vaultTab.windowId, { focused: true });
      }
      return {};
    }
    if (message.type === "lock") {
      review = undefined;
      await Promise.all([...vaults.values()].filter(connection => connection.state?.token)
        .map(connection => vaultCall(connection, "lock")));
      await freshVault(vault);
      return {};
    }

    const offer = state === "unlocked" ? await currentOffer(tab, origin) : null;
    if (message.type === "view") {
      if (review && (!offer || review.token !== vault?.state?.token)) review = undefined;
      return { state, origin, pattern: site && pattern(site), approved: origin && await allowed(origin), offer: Boolean(offer) };
    }
    if (!offer || offer.token !== vault.state?.token || closed) {
      review = undefined;
      return asError(noForm);
    }
    if (message.type === "review") {
      const token = vault.state.token;
      if (!await vaultCall(vault, "verify", { token }) || !await allowed(origin) ||
          (await activeTab())?.id !== offer.tab || closed) return asError(noForm);
      const credential = await inspect(offer, "review");
      if (!credential || closed) return asError(noForm);
      const items = await vaultCall(vault, "matches", { token, origin, username: credential.username });
      if (!items || vault.state?.token !== token || closed) return asError(noForm);
      review = { offer, vault, token, credential, items, expires: Date.now() + offerMs };
      return { origin, username: credential.username, items };
    }
    if (message.type === "save") {
      const confirmed = review;
      review = undefined;
      if (!confirmed || confirmed.expires < Date.now() || confirmed.token !== vault.state?.token ||
          confirmed.offer.document !== offer.document || confirmed.offer.form !== offer.form) return asError(noForm);
      const item = confirmed.items.find(item => item.id === message.item);
      if (message.item && !item) return asError(noForm);
      if (!await vaultCall(vault, "verify", { token: confirmed.token }) || !await allowed(origin) ||
          (await activeTab())?.id !== offer.tab || closed) return asError(noForm);
      const credential = await inspect(offer, "review");
      if (!credential || credential.username !== confirmed.credential.username ||
          credential.password !== confirmed.credential.password || closed ||
          !await allowed(origin) || (await activeTab())?.id !== offer.tab || vault.state?.token !== confirmed.token) {
        discard(offer.tab);
        return asError(noForm);
      }
      discard(offer.tab);
      const result = await vaultCall(vault, "save", { token: confirmed.token, origin, item, credential });
      return result === true ? {} : asError("Could not confirm the write. Check the vault, then review the form again.");
    }
    return asError(noForm);
  }

  port.onMessage.addListener(message => {
    void queue(() => closed ? null : dispatch(message)).catch(() => asError(noForm)).then(result => {
      if (!closed) port.postMessage({ id: message.id, result });
    });
  });
  port.onDisconnect.addListener(() => {
    closed = true;
    review = undefined;
  });
}

export function installVaultPopup(vaultOrigin, beginCheckout) {
  void queue(async () => {
    const data = await chrome.storage.local.get(approvalKey);
    for (const origin of data[approvalKey] ?? []) {
      const url = link(origin);
      if (url?.origin === origin && origin !== vaultOrigin) origins.set(origin, pattern(url));
    }
    await scriptRegistration();
  }).catch(() => {});
  void setBadge();

  chrome.tabs.onRemoved.addListener(discard);
  chrome.tabs.onUpdated.addListener((id, details) => {
    if (details.url || details.status === "loading") discard(id);
  });
  chrome.permissions.onRemoved.addListener(() => {
    void queue(async () => {
      for (const origin of origins.keys()) if (!await allowed(origin)) origins.delete(origin);
      await chrome.storage.local.set({ [approvalKey]: [...origins.keys()] });
      await scriptRegistration();
      for (const [id, offer] of offers) if (!origins.has(offer.origin)) discard(id);
    }).catch(() => {});
  });

  chrome.runtime.onMessage.addListener((message, sender, reply) => {
    if (message?.type !== "login-edited") return;
    void queue(() => signal(sender)).then(reply, () => reply(false));
    return true;
  });
  chrome.runtime.onConnect.addListener(port => {
    const { sender } = port;
    if (port.name === "openpass-vault" && sender.frameId === 0 && sender.tab &&
        sender.origin === vaultOrigin && link(sender.url)?.pathname === "/") connectVault(port);
    if (port.name === "openpass-popup" && sender.url === chrome.runtime.getURL("popup.html")) {
      connectPopup(port, vaultOrigin, beginCheckout);
    }
  });
}
