import { loginFieldsInPage } from "./login-fields.mjs";

const extensionApi = globalThis.browser?.runtime?.getBrowserInfo ? globalThis.browser : globalThis.chrome;
export const standaloneVaultOrigin = "https://127.0.0.1:8443";

const approvalKey = "loginPromptOrigins";
const pendingApprovalKey = "pendingLoginPromptApproval";
const approvalMs = 120000;
const offerMs = 90000;
const noForm = "The form or vault changed. Return to the populated login page and start again.";
const origins = new Map();
const offers = new Map();
const pickerTabs = new Map();
const inlineRequests = new Map();
let pickerToken;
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
  return Boolean(url && origins.has(origin) && await extensionApi.permissions.contains({ origins: [pattern(url)] }));
}

async function scriptRegistration() {
  const id = "approved-login-prompts";
  const matches = [...new Set(origins.values())];
  const [registered] = await extensionApi.scripting.getRegisteredContentScripts({ ids: [id] });
  if (!matches.length) {
    if (registered) await extensionApi.scripting.unregisterContentScripts({ ids: [id] });
    return;
  }
  if (registered) await extensionApi.scripting.updateContentScripts([{ id, matches }]);
  else await extensionApi.scripting.registerContentScripts([{ id, matches, js: ["site-offer.js"], persistAcrossSessions: true }]);
}

async function setBadge() {
  const unlocked = getVault()?.state?.mode === "unlocked";
  await Promise.all([
    extensionApi.action.setBadgeText({ text: unlocked ? "ON" : "" }),
    extensionApi.action.setBadgeBackgroundColor({ color: unlocked ? "#157347" : "#53565a" }),
    extensionApi.action.setTitle({ title: unlocked ? "openPass · Vault unlocked" : "openPass · Vault locked or signed out" }),
  ]).catch(() => {});
}

// The last selected vault tab owns the toolbar even while locked. Never
// silently substitute another open tab when that selection disappears.
let selectedTab;
const clearActions = new Set();
function getVault() {
  return [...vaults.values()].find(vault => vault.port.sender.tab.id === selectedTab);
}

function selectTab(tabId) {
  if (selectedTab === tabId) return;
  selectedTab = tabId;
  refreshBadges();
}

function discard(tabId) {
  if (!offers.delete(tabId)) return;
  void extensionApi.tabs.sendMessage(tabId, { type: "hide-login-offer" }).catch(() => {});
}

// Keep tab IDs, an opaque document binding and a deadline. A new
// navigation or tab switch cancels the return. No site URL is persisted.
const returnKey = "personalUnlockReturn";

async function pendingReturn() {
  const record = (await extensionApi.storage.session.get(returnKey))[returnKey];
  if (record && record.until <= Date.now()) {
    await extensionApi.storage.session.remove(returnKey);
    return;
  }
  return record;
}

async function cancelReturn(matches) {
  const record = await pendingReturn();
  if (record && matches(record)) await extensionApi.storage.session.remove(returnKey);
}

async function returnAfterUnlock(vault) {
  const record = await pendingReturn();
  if (!record || record.vault !== vault.port.sender.tab.id) return;
  await extensionApi.storage.session.remove(returnKey);
  if (record.context ? record.context !== vault.state?.context : vault.state?.company) return;
  const source = await extensionApi.tabs.get(record.site);
  const [current] = await extensionApi.tabs.query({ active: true, lastFocusedWindow: true });
  if (getVault() !== vault || !vault.state?.token || current?.id !== record.vault ||
      source.windowId !== current.windowId || current.windowId !== record.windowId ||
      source.status === "loading" || !link(source.url) || record.until <= Date.now()) return;
  await extensionApi.tabs.update(source.id, { active: true });
}

async function openVaultTab(vault, origin, tab, message) {
  const state = vault?.state?.mode ?? "signedOut";
  const signIn = message.signIn === true && state === "signedOut";
  const target = origin + (signIn ? "/auth/login" : "/");
  const existing = vault?.port.sender.tab;
  await extensionApi.storage.session.remove(returnKey);
  const opened = existing
    ? await extensionApi.tabs.update(existing.id, signIn ? { active: true, url: target } : { active: true })
    : await extensionApi.tabs.create({ url: target, windowId: message.windowId });
  if (message.resume && state !== "unlocked" && link(tab?.url)?.origin &&
      link(tab.url).origin !== origin && tab.windowId === opened.windowId && tab.id !== opened.id) {
    await extensionApi.storage.session.set({
      [returnKey]: { windowId: opened.windowId, vault: opened.id, site: tab.id, context: vault?.state?.context, until: Date.now() + 300000 },
    });
  }
  if (existing) await extensionApi.windows.update(opened.windowId, { focused: true });
  return {};
}

function refreshBadges() {
  void setBadge();
  const token = getVault()?.state?.token;
  for (const [tabId, offer] of offers) if (token !== offer.token) discard(tabId);
  if (pickerToken !== token) {
    pickerToken = token;
    for (const clear of clearActions) clear();
    if (token) {
      const current = getVault();
      void queue(() => returnAfterUnlock(current)).catch(() => {});
    }
    inlineRequests.clear();
    for (const target of pickerTabs.values()) sendPickerState(target, Boolean(token), true);
  }
}

function sendPickerState(target, unlocked, clear = false) {
  if (!unlocked || target.suggestions?.token !== pickerToken) target.suggestions = undefined;
  if (!target.port) {
    void extensionApi.tabs.sendMessage(target.tab, { type: "login-picker-state", unlocked },
      { documentId: target.document }).catch(() => {});
    return;
  }
  try { target.port.postMessage({ unlocked, clear }); }
  catch { /* A disconnected page cannot retain its confirmed unlock. */ }
}

function forgetPicker(tab) {
  const target = pickerTabs.get(tab);
  if (target) sendPickerState(target, false);
  pickerTabs.delete(tab);
  inlineRequests.delete(tab);
}

function vaultCall(vault, type, data = {}) {
  if (!vault || (type !== "lock" && vault !== getVault())) return Promise.resolve(null);
  const id = crypto.randomUUID();
  return new Promise(resolve => {
    const timeout = setTimeout(() => {
      vault.pending.delete(id);
      resolve(null);
    }, type === "state" ? 1200 : 10000);
    vault.pending.set(id, result => {
      clearTimeout(timeout);
      resolve(vault === getVault() || type === "lock" ? result : null);
    });
    try { vault.port.postMessage({ id, type, ...data }); }
    catch { vault.pending.get(id)?.(null); vault.pending.delete(id); }
  });
}

async function freshVault(vault = getVault()) {
  if (!vault || vault !== getVault()) return null;
  if (vault.stateRead) return vault.stateRead;
  const revision = vault.stateRevision;
  vault.stateRead = vaultCall(vault, "state").then(state => {
    if (!vaults.has(vault.port) || vault !== getVault()) return null;
    // A newer notification owns the state even if this older read times out.
    if (vault.stateRevision === revision) {
      vault.state = state;
      refreshBadges();
    }
    return vault.state ? vault : null;
  }).finally(() => { vault.stateRead = null; });
  return vault.stateRead;
}

function connectVault(port) {
  const vault = { port, state: null, stateRead: null, stateRevision: 0, pending: new Map() };
  vaults.set(port, vault);
  if (selectedTab === undefined || port.sender.tab.active) selectTab(port.sender.tab.id);
  port.onMessage.addListener(message => {
    if (Object.hasOwn(message, "state")) {
      vault.stateRevision++;
      vault.state = message.state;
      if (message.selected) selectTab(port.sender.tab.id);
      if (message.state?.company || message.state?.mode === "signedOut") {
        void queue(() => cancelReturn(record => record.vault === port.sender.tab.id &&
          (record.context ? record.context !== message.state?.context : Boolean(message.state?.company)))).catch(() => {});
      }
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

async function activeTab(windowId) {
  const window = Number.isInteger(windowId) ? { windowId } : { lastFocusedWindow: true };
  const [tab] = await extensionApi.tabs.query({ active: true, ...window });
  return tab;
}

async function currentOffer(tab, origin) {
  // Some native popup transitions temporarily lack a tab URL. Withhold the
  // offer until that context is known again without treating this as navigation.
  if (!origin) return null;
  const offer = offers.get(tab?.id);
  if (!offer) return null;
  if (offer.origin === origin && offer.expires > Date.now() && await allowed(origin)) return offer;
  discard(tab.id);
  return null;
}

async function inspectDocument(target, type, values) {
  const scope = { tabId: target.tab };
  if (target.document) scope.documentIds = [target.document];
  const [result] = await extensionApi.scripting.executeScript({
    target: scope,
    func: loginFieldsInPage,
    args: [target.origin, { type, offerId: target.form, values }],
  }).catch(() => []);
  return result;
}

async function inspect(target, type, values) {
  return (await inspectDocument(target, type, values))?.result ?? null;
}

async function restorePickerTabs() {
  const matches = [...new Set(origins.values())];
  if (!matches.length) return;
  const tabs = await extensionApi.tabs.query({ url: matches });
  for (const tab of tabs) {
    const origin = link(tab.url)?.origin;
    if (!Number.isInteger(tab.id) || !await allowed(origin) || pickerTabs.has(tab.id)) continue;
    const page = await inspectDocument({ tab: tab.id, origin }, "picker-eligible");
    if (!page?.result || !page.documentId) continue;
    const target = { tab: tab.id, origin, document: page.documentId };
    pickerTabs.set(tab.id, target);
    sendPickerState(target, Boolean(getVault()?.state?.token));
  }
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
  if (!offer.form || token !== pickerToken) return false;
  const previous = offers.get(tab);
  offers.set(tab, offer);
  setTimeout(() => {
    if (offers.get(tab) === offer) discard(tab);
  }, offerMs);
  return previous?.document !== offer.document || previous.form !== offer.form;
}

function pickerTarget(sender) {
  const url = link(sender.url);
  if (sender.frameId !== 0 || !sender.documentId || !Number.isInteger(sender.tab?.id) ||
      !url || sender.origin !== url.origin) return null;
  return { tab: sender.tab.id, origin: url.origin, document: sender.documentId };
}

function connectPicker(port) {
  const source = pickerTarget(port.sender);
  if (!source) return;
  const target = { ...source, port };
  let connected = true;

  async function refresh() {
    if (!connected) return;
    const eligible = await allowed(target.origin) && await inspect(target, "picker-eligible");
    if (!connected) return;
    if (!eligible) {
      if (pickerTabs.get(target.tab) === target) forgetPicker(target.tab);
      else sendPickerState(target, false);
      return;
    }
    pickerTabs.set(target.tab, target);
    const vault = await freshVault();
    if (connected && pickerTabs.get(target.tab) === target) sendPickerState(target, Boolean(vault?.state?.token));
  }

  port.onMessage.addListener(message => {
    if (message?.type === "refresh") void queue(refresh).catch(() => {
      if (pickerTabs.get(target.tab) === target) forgetPicker(target.tab);
      else sendPickerState(target, false);
    });
  });
  port.onDisconnect.addListener(() => {
    connected = false;
    if (pickerTabs.get(target.tab) === target) forgetPicker(target.tab);
  });
}

// A registered content script receives only exact-site labels and short-lived
// choice handles. Vault identifiers and versions stay in the worker.
async function suggestions(sender) {
  const source = pickerTarget(sender);
  const target = pickerTabs.get(source?.tab);
  if (!source || target?.document !== source.document || target.origin !== source.origin ||
      !await allowed(target.origin) || (await activeTab())?.id !== target.tab) return [];
  target.suggestions = undefined;
  const form = await inspect(target, "suggest");
  if (!form) return [];
  const vault = await freshVault();
  const token = vault?.state?.token;
  if (!token) return [];
  const items = await vaultCall(vault, "matches", { token, origin: target.origin, username: null });
  if (!items || !await allowed(target.origin) || (await activeTab())?.id !== target.tab ||
      !await inspect({ ...target, form }, "check-suggestion") ||
      pickerTabs.get(target.tab) !== target || vault.state?.token !== token || token !== pickerToken) return [];
  const rows = items.map(item => ({ handle: crypto.randomUUID(), item }));
  target.suggestions = { token, form, rows, until: Date.now() + offerMs };
  return rows.map(({ handle, item }) => ({ handle, title: item.title, username: item.username }));
}

async function openInlinePicker(sender, handle) {
  const source = pickerTarget(sender);
  const target = pickerTabs.get(source?.tab);
  if (!source || target?.document !== source.document || target.origin !== source.origin ||
      !await allowed(source.origin) || !await inspect(target, "picker-eligible")) return false;
  const vault = await freshVault();
  if (!vault?.state?.token || (await activeTab())?.id !== target.tab) return false;
  const menu = target.suggestions;
  target.suggestions = undefined;
  const selected = menu?.rows.find(row => row.handle === handle)?.item;
  if (handle && (!selected || menu.until <= Date.now() || menu.token !== vault.state.token ||
      !await inspect({ ...target, form: menu.form }, "check-suggestion"))) return false;
  inlineRequests.set(target.tab, { document: target.document, selected,
    form: selected && menu.form, token: vault.state.token, expires: Date.now() + 10000 });
  try {
    await extensionApi.action.openPopup({ windowId: sender.tab.windowId });
    return true;
  } catch {
    // The toolbar picker remains available if this Chrome cannot open a popup programmatically.
    if (!selected) inlineRequests.delete(target.tab);
    return false;
  }
}

async function changeApproval(url, enable, tabId) {
  const host = pattern(url);
  if (enable) {
    if (!await extensionApi.permissions.contains({ origins: [host] })) throw new Error("Browser site access is required.");
    origins.set(url.origin, host);
  } else origins.delete(url.origin);
  await extensionApi.storage.local.set({ [approvalKey]: [...origins.keys()] });
  if (!enable && ![...origins.values()].includes(host)) await extensionApi.permissions.remove({ origins: [host] });
  await scriptRegistration();
  if (enable) {
    await extensionApi.scripting.executeScript({ target: { tabId }, files: ["site-offer.js"] }).catch(() => {});
  } else {
    for (const [id, offer] of offers) if (offer.origin === url.origin) discard(id);
    for (const [id, target] of pickerTabs) if (target.origin === url.origin) forgetPicker(id);
  }
}

async function completeApproval() {
  const { [pendingApprovalKey]: pending } = await extensionApi.storage.session.get(pendingApprovalKey);
  if (!pending) return;
  const { origin, tabId, windowId, expires } = pending;
  const site = link(origin);
  const tab = expires > Date.now() && Number.isInteger(windowId) && await activeTab(windowId);
  if (!site || !tab || tab.id !== tabId || link(tab.url)?.origin !== site.origin) {
    await extensionApi.storage.session.remove(pendingApprovalKey);
    return;
  }
  if (!await extensionApi.permissions.contains({ origins: [pattern(site)] })) return;
  await changeApproval(site, true, tab.id);
  await extensionApi.storage.session.remove(pendingApprovalKey);
}

async function beginApproval(message, vaultOrigin) {
  const { windowId } = message;
  const tab = Number.isInteger(windowId) && await activeTab(windowId);
  const site = link(tab?.url);
  if (!Number.isInteger(tab?.id) || !site || site.origin === vaultOrigin || site.origin !== message.origin ||
      typeof message.id !== "string") return asError("Return to the original site and try again.");
  await extensionApi.storage.session.set({
    [pendingApprovalKey]: { id: message.id, origin: site.origin, tabId: tab.id, windowId, expires: Date.now() + approvalMs },
  });
  // The permission change can reach the worker before this message or after the toolbar popup closes.
  await completeApproval();
  return {};
}

async function cancelApproval(id) {
  const { [pendingApprovalKey]: pending } = await extensionApi.storage.session.get(pendingApprovalKey);
  if (pending?.id === id) await extensionApi.storage.session.remove(pendingApprovalKey);
  return {};
}

function asError(message) { return { error: message }; }

function connectPopup(port, vaultOrigin, beginCheckout) {
  let review;
  let picker;
  let directory;
  let seen;
  let closed = false;
  const clear = () => { review = picker = directory = undefined; };
  clearActions.add(clear);

  async function dispatch(message) {
    const { windowId } = message;
    const currentTab = () => Number.isInteger(windowId) ? activeTab(windowId) : undefined;
    const tab = await currentTab();
    const url = link(tab?.url);
    const site = url?.origin !== vaultOrigin && url;
    const origin = site?.origin;

    if (message.type === "disable-approval" && origin && origin === message.origin) {
      const { [pendingApprovalKey]: pending } = await extensionApi.storage.session.get(pendingApprovalKey);
      if (pending?.origin === origin) await extensionApi.storage.session.remove(pendingApprovalKey);
      await changeApproval(site, false, tab.id);
      review = undefined;
      picker = undefined;
      return {};
    }
    if (message.type === "manual") {
      if (getVault()?.state?.company) return asError("Open Personal to use Personal form tools.");
      if (site && beginCheckout && await beginCheckout(tab)) return {};
      return asError("Open a supported HTTPS login or checkout form and try again.");
    }
    if (message.type === "dismiss") {
      review = undefined;
      discard(tab?.id);
      return {};
    }

    const boundVault = message.type === "save" ? review?.vault : message.type === "fill" ? picker?.vault : undefined;
    const vault = await freshVault(boundVault);
    const state = vault?.state?.mode ?? "signedOut";
    const company = vault?.state?.company;
    const destination = company ? company + " · Employee" : "Personal";
    if (message.type === "open") return openVaultTab(vault, vaultOrigin, tab, message);
    if (message.type === "navigate" || message.type === "choose-vault") {
      if (!vault || seen !== vault || closed || !["locked", "unlocked"].includes(state)) return asError("Sign in again.");
      const item = message.type === "choose-vault" ? "vaults" : message.item;
      review = undefined;
      picker = undefined;
      directory = undefined;
      discard(tab?.id);
      inlineRequests.delete(tab?.id);
      await extensionApi.storage.session.remove(returnKey);
      if (item === "offline" && !company) {
        await extensionApi.tabs.create({ url: vaultOrigin + "/offline/", windowId });
        return {};
      }
      // Both Vaults controls use the same authenticated web picker.
      const opened = item === "vaults" ? await vaultCall(vault, "choose-vault") :
        await vaultCall(vault, "navigate", { item });
      if (!opened) return asError("Finish the current vault action and try again.");
      return openVaultTab(vault, vaultOrigin, tab, {});
    }
    if (message.type === "directory") {
      directory = undefined;
      if (state !== "unlocked" || !vault || vault !== seen || closed) return asError("Unlock the selected vault first.");
      const token = vault.state.token;
      const items = await vaultCall(vault, "directory", { token });
      if (!items || closed || vault.state?.token !== token) return asError("Search unavailable. Check the selected vault and try again.");
      directory = { vault, token, items, id: crypto.randomUUID() };
      picker = undefined;
      return { items, id: directory.id };
    }
    if (message.type === "close-search") {
      directory = undefined;
      return {};
    }
    if (message.type === "show-item") {
      const entry = directory?.items.find(row => row.id === message.item);
      if (closed || !entry || directory.vault !== vault || directory.token !== vault.state?.token ||
          directory.id !== message.directory) return asError("Reopen search and select this item again.");
      const token = directory.token;
      const item = { id: entry.id, version: entry.version, audience: entry.audience };
      if (!await vaultCall(vault, "show-item", { token, item }) || vault.state?.token !== token) {
        return asError("Could not open the item. Check for edits in the selected vault and search again.");
      }
      return openVaultTab(vault, vaultOrigin, tab, {});
    }
    if (message.type === "lock") {
      clear();
      if (!vault || vault !== seen) return asError("Select the vault again.");
      await Promise.all([...vaults.values()]
        .filter(connection => connection.state?.token && connection.state.company === company)
        .map(connection => vaultCall(connection, "lock")));
      await freshVault(vault);
      return {};
    }

    const approved = Boolean(origin && await allowed(origin));
    const siteTarget = pickerTabs.get(tab?.id);
    const target = approved && state === "unlocked" && siteTarget?.origin === origin &&
      (siteTarget.port || await inspect(siteTarget, "picker-eligible")) ? siteTarget : null;
    const offer = state === "unlocked" ? await currentOffer(tab, origin) : null;
    if (message.type === "view") {
      seen = vault;
      if (directory && (directory.vault !== vault || directory.token !== vault?.state?.token)) directory = undefined;
      if (review && (!offer || review.token !== vault?.state?.token)) review = undefined;
      if (picker && (!target || picker.token !== vault?.state?.token || picker.target.document !== target.document ||
          picker.expires <= Date.now())) {
        picker = undefined;
      }
      const inline = inlineRequests.get(tab?.id);
      return { state, origin, company, destination, account: vault?.state?.account, directory: directory?.id, pattern: site && pattern(site), approved, formTools: Boolean(beginCheckout && !company),
        offer: Boolean(offer), canFill: Boolean(target),
        pickerOpen: Boolean(picker), inlineFill: Boolean(target && inline?.document === target.document && inline.expires > Date.now()) };
    }
    if (message.type === "cancel-fill") {
      picker = undefined;
      return {};
    }
    if (message.type === "picker") {
      const inline = inlineRequests.get(tab?.id);
      inlineRequests.delete(tab?.id);
      if (!target || closed) return asError(noForm);
      const form = await inspect(target, "pick-target");
      if (!form || closed) return asError("No supported sign-in form is available on this page.");
      const token = vault.state.token;
      const items = await vaultCall(vault, "matches", { token, origin, username: null });
      if (!items || vault.state?.token !== token || closed) return asError(noForm);
      const choice = inline?.selected;
      if (choice && (inline.document !== target.document || inline.token !== token || inline.expires <= Date.now() ||
          !items.some(item => item.id === choice.id && item.version === choice.version && item.audience === choice.audience) ||
          !await inspect({ ...target, form: inline.form }, "check-suggestion"))) return asError(noForm);
      picker = { target: { ...target, form }, vault, token, items, expires: Date.now() + offerMs };
      return { origin, items, selected: choice?.id };
    }
    if (message.type === "fill") {
      const confirmed = picker;
      picker = undefined;
      if (!confirmed || !target || confirmed.token !== vault.state?.token ||
          confirmed.target.document !== target.document || confirmed.expires < Date.now() || closed) return asError(noForm);
      const item = confirmed.items.find(item => item.id === message.item);
      if (!item || !await inspect(confirmed.target, "fill-target") || closed || !await allowed(origin) ||
          (await currentTab())?.id !== target.tab) return asError(noForm);
      const values = await vaultCall(vault, "fill", { token: confirmed.token, origin, item });
      if (!values || !await allowed(origin) || (await currentTab())?.id !== target.tab ||
          closed || getVault() !== vault || vault.state?.token !== confirmed.token) return asError(noForm);
      const result = await inspect(confirmed.target, "fill-selected", values);
      return result?.filled ? {} : asError("Could not fill this form. Clear the password field and try again.");
    }
    if (!offer || offer.token !== vault.state?.token || closed) {
      review = undefined;
      return asError(noForm);
    }
    if (message.type === "review") {
      const token = vault.state.token;
      if (!await vaultCall(vault, "verify", { token }) || !await allowed(origin) ||
          (await currentTab())?.id !== offer.tab || closed) return asError(noForm);
      const credential = await inspect(offer, "review");
      if (!credential || closed) return asError(noForm);
      const items = await vaultCall(vault, "matches", { token, origin, username: credential.username, review: true });
      if (!items || vault.state?.token !== token || closed) return asError(noForm);
      review = { offer, vault, token, credential, items, expires: Date.now() + offerMs };
      return { origin, username: credential.username, items, company };
    }
    if (message.type === "save") {
      const confirmed = review;
      review = undefined;
      if (!confirmed || confirmed.expires < Date.now() || confirmed.token !== vault.state?.token ||
          confirmed.offer.document !== offer.document || confirmed.offer.form !== offer.form) return asError(noForm);
      const item = confirmed.items.find(item => item.id === message.item);
      if (message.item && !item) return asError(noForm);
      if (!await vaultCall(vault, "verify", { token: confirmed.token }) || !await allowed(origin) ||
          (await currentTab())?.id !== offer.tab || closed) return asError(noForm);
      const credential = await inspect(offer, "review");
      if (!credential || credential.username !== confirmed.credential.username ||
          credential.password !== confirmed.credential.password || closed ||
          !await allowed(origin) || (await currentTab())?.id !== offer.tab || vault.state?.token !== confirmed.token) {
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
    clearActions.delete(clear);
    clear();
  });
}

export function installVaultPopup(vaultOrigin, beginCheckout) {
  void queue(async () => {
    const data = await extensionApi.storage.local.get(approvalKey);
    for (const origin of data[approvalKey] ?? []) {
      const url = link(origin);
      if (url?.origin === origin && origin !== vaultOrigin) origins.set(origin, pattern(url));
    }
    await scriptRegistration();
    await restorePickerTabs();
    await completeApproval();
  }).catch(() => {});
  void setBadge();

  function forgetTab(id) {
    discard(id);
    forgetPicker(id);
  }
  const invalidate = test => void queue(() => cancelReturn(test)).catch(() => {});
  extensionApi.tabs.onActivated.addListener(({ windowId, tabId }) => {
    if ([...vaults.values()].some(vault => vault.port.sender.tab.id === tabId)) selectTab(tabId);
    invalidate(record => windowId === record.windowId && tabId !== record.vault);
  });
  extensionApi.tabs.onRemoved.addListener(id => {
    forgetTab(id);
    invalidate(record => id === record.site || id === record.vault);
  });
  extensionApi.tabs.onUpdated.addListener((id, details) => {
    if (details.url || details.status === "loading") {
      invalidate(record => id === record.site);
      discard(id);
      inlineRequests.delete(id);
      const target = pickerTabs.get(id);
      if (target && details.url) {
        target.suggestions = undefined;
        sendPickerState(target, Boolean(pickerToken), true);
      }
      // The port owns the registration. History changes can leave the same form in the same document.
      if (details.status === "loading" && !pickerTabs.get(id)?.port) forgetPicker(id);
    }
  });
  extensionApi.permissions.onAdded.addListener(() => {
    void queue(completeApproval).catch(() => {});
  });
  extensionApi.permissions.onRemoved.addListener(() => {
    void queue(async () => {
      for (const origin of origins.keys()) if (!await allowed(origin)) origins.delete(origin);
      await extensionApi.storage.local.set({ [approvalKey]: [...origins.keys()] });
      await scriptRegistration();
      for (const [id, offer] of offers) if (!origins.has(offer.origin)) discard(id);
      for (const [id, target] of pickerTabs) if (!origins.has(target.origin)) forgetPicker(id);
    }).catch(() => {});
  });

  extensionApi.runtime.onMessage.addListener((message, sender, reply) => {
    const type = message?.type;
    if (type === "begin-site-approval" || type === "cancel-site-approval") {
      if (sender.url !== extensionApi.runtime.getURL("popup.html")) return;
      void queue(() => type === "begin-site-approval" ? beginApproval(message, vaultOrigin) :
        cancelApproval(message.id)).then(reply, () => reply(asError("Could not change save prompts for this site.")));
      return true;
    }
    if (type === "login-suggestions") {
      void queue(() => suggestions(sender)).then(reply, () => reply([]));
      return true;
    }
    if (!["login-edited", "choose-login-inline"].includes(type)) return;
    void queue(() => type === "login-edited" ? signal(sender) : openInlinePicker(sender, message.handle)).then(reply, () => reply(false));
    return true;
  });
  extensionApi.runtime.onConnect.addListener(port => {
    const { sender } = port;
    if (port.name === "openpass-picker") connectPicker(port);
    if (port.name === "openpass-vault" && sender.frameId === 0 && sender.tab &&
        sender.origin === vaultOrigin && ["/", "/employee/"].includes(link(sender.url)?.pathname)) connectVault(port);
    if (port.name === "openpass-popup" && sender.url === extensionApi.runtime.getURL("popup.html")) {
      connectPopup(port, vaultOrigin, beginCheckout);
    }
  });
}
