const firefox = Boolean(globalThis.browser?.runtime?.getBrowserInfo);
const extensionApi = firefox ? globalThis.browser : globalThis.chrome;
const $ = id => document.getElementById(id);
const port = extensionApi.runtime.connect({ name: "openpass-popup" });
const pending = new Map();
let windowId;
let view;
let review;
let picker;
let selectedId;
let directory;
let firstView = true;
let fetchingPicker = false;
let refreshing = false;
let busy = false;

function call(type, fields = {}) {
  const id = crypto.randomUUID();
  return new Promise((resolve, reject) => {
    const timeout = setTimeout(() => {
      pending.delete(id);
      reject(new Error("The request timed out."));
    }, 12000);
    pending.set(id, message => {
      clearTimeout(timeout);
      if (message?.error) reject(new Error(message.error));
      else resolve(message);
    });
    port.postMessage({ id, type, ...fields, windowId });
  });
}

port.onMessage.addListener(({ id, result }) => {
  pending.get(id)?.(result);
  pending.delete(id);
});

function render(next) {
  const label = { signedOut: "Signed out", locked: "Vault locked", unlocked: "Vault unlocked" };
  const destination = next.destination ?? "Personal";
  const search = next.company ? "Search Employee" : "Search Personal";
  $("destination").textContent = destination;
  $("search-label").textContent = search;
  $("query").setAttribute("aria-label", search);
  $("directory").setAttribute("aria-label", "All " + destination + " items");
  $("offline").hidden = $("account-view").hidden = Boolean(next.company);
  view = next;
  $("state-label").textContent = label[next.state] ?? "Vault status unavailable";
  const signedIn = next.state === "locked" || next.state === "unlocked";
  $("profile").hidden = !signedIn;
  $("profile-name").textContent = signedIn ? next.account || "Personal account" : "";
  if (!signedIn) toggleProfile(false);
  $("search-all").hidden = next.state !== "unlocked";
  if (directory && (next.state !== "unlocked" || next.directory !== directory.id)) {
    closeSearch();
    showStatus(destination + " changed. Unlock and search again.");
  }
  $("vault-state").dataset.state = next.state;
  $("start").hidden = !label[next.state] || next.state === "unlocked";
  $("start").toggleAttribute("data-locked", next.state === "locked");
  $("start").setAttribute("aria-label", next.state === "signedOut" ? "Sign in" : "Unlock");
  $("start-label").textContent = next.state === "signedOut" ? "Sign in" : "Unlock";
  $("lock").hidden = next.state !== "unlocked";
  $("site").hidden = !next.origin;
  $("manual").hidden = !next.formTools;
  $("choose-vault").hidden = !["locked", "unlocked"].includes(next.state);
  $("site-tools").hidden = !next.origin && $("choose-vault").hidden;
  $("origin").textContent = next.origin ?? "";
  $("approval").setAttribute("aria-checked", String(Boolean(next.approved)));
  $("approval-state").textContent = next.approved ? "On" : "Off";
  if (picker && (!next.pickerOpen || !next.canFill || next.origin !== picker.origin)) clearPicker();
  $("choose").hidden = !next.canFill || next.offer || Boolean(picker);
  if (review && (!next.offer || next.origin !== review.origin)) {
    clearReview();
    showStatus("The form or vault changed. Start again from the login page.");
  }
}

port.onDisconnect.addListener(() => {
  for (const resolve of pending.values()) resolve({ error: "The vault connection closed. Reopen the popup." });
  pending.clear();
  clearReview();
  clearPicker();
  render({ state: "unknown" });
});

function clearReview() {
  review = undefined;
  $("confirmation").hidden = true;
  $("account").textContent = "";
  $("ownership").textContent = "";
  $("ownership").hidden = true;
  $("item").replaceChildren(new Option("New login", ""));
}

function showReview(result) {
  review = result;
  $("review-origin").textContent = result.origin;
  $("account").textContent = result.username ? "Account: " + result.username : "No username on this form";
  for (const item of result.items) $("item").add(new Option(item.title + " · " + item.username, item.id));
  if (result.items.length === 1) $("item").value = result.items[0].id;
  $("update-label").hidden = !result.items.length;
  updateAction();
  $("confirmation").hidden = false;
}

function updateAction() {
  const selected = review?.items.find(item => item.id === $("item").value);
  $("ownership").hidden = !review?.company;
  if (review?.company) {
    const readers = selected?.readers ?? 1;
    const audience = readers === 1 ? "Only you have ordinary access." :
      "Shared with " + readers + " people including you. Their access will stay the same.";
    $("ownership").textContent = review.company + " owns this Employee login. " + audience +
      (selected?.targets ? " Access through " + selected.targets + "." : "") +
      " Its authorized administrators can recover and transfer it.";
  }
  $("save").textContent = selected ? "Update login" : "Save login";
  $("save").disabled = busy || !review;
}

function clearPicker() {
  picker = undefined;
  selectedId = undefined;
  $("search-logins").value = "";
  $("fill-items").replaceChildren();
  renderDetails();
  $("picker").hidden = true;
}

function initial(title) {
  return [...title.trim()][0]?.toUpperCase() ?? "•";
}

function renderDetails() {
  const item = picker?.items.find(candidate => candidate.id === selectedId);
  $("login-details").hidden = !item;
  $("choose-hint").hidden = Boolean(item);
  $("fill").disabled = busy || !item;
  $("detail-mark").textContent = item ? initial(item.title) : "";
  $("detail-title").textContent = item?.title ?? "";
  $("detail-username").textContent = item ? item.username || "No username saved" : "";
  $("fill-origin").textContent = item ? picker.origin : "";
}

function loginOption(item) {
  const label = document.createElement("label");
  label.className = "result";
  const radio = document.createElement("input");
  radio.type = "radio";
  radio.name = "saved-login";
  radio.value = item.id;
  radio.checked = selectedId === item.id;
  radio.onchange = () => {
    selectedId = item.id;
    renderDetails();
  };
  const mark = document.createElement("span");
  mark.className = "login-mark";
  mark.setAttribute("aria-hidden", "true");
  mark.textContent = initial(item.title);
  const summary = document.createElement("span");
  const title = document.createElement("span");
  title.className = "result-name";
  title.textContent = item.title;
  const account = document.createElement("span");
  account.className = "result-account";
  account.textContent = item.username;
  summary.append(title, account);
  label.append(radio, mark, summary);
  return label;
}

function renderResults() {
  const query = $("search-logins").value.trim().toLowerCase();
  const items = picker.items.filter(item =>
    item.title.toLowerCase().includes(query) || (item.username ?? "").toLowerCase().includes(query));
  if (!items.some(item => item.id === selectedId)) selectedId = undefined;
  $("fill-items").replaceChildren(...items.map(loginOption));
  $("no-items").hidden = items.length > 0;
  $("no-items").textContent = query ? "No matching logins." : "No saved logins for this site.";
  renderDetails();
}

async function showPicker(explicit = false) {
  if (fetchingPicker) return;
  fetchingPicker = true;
  // Do not offer a second click while the initial picker is loading.
  $("choose").hidden = true;
  try {
    picker = { ...await call("picker"), explicit };
    clearReview();
    selectedId = picker.selected ?? (picker.items.length === 1 ? picker.items[0].id : undefined);
    $("search-logins").value = "";
    renderResults();
    $("picker").hidden = false;
    // Let keyboard users enter Firefox’s newly opened toolbar panel first.
    if (explicit || !firefox) $("search-logins").focus();
  } finally {
    fetchingPicker = false;
    $("choose").hidden = !view?.canFill || Boolean(view.offer || picker);
  }
}

async function refresh() {
  if (refreshing) return;
  refreshing = true;
  try {
    windowId ??= (await extensionApi.windows.getCurrent()).id;
    const next = await call("view");
    render(next);
    if (directory) return;
    const openOnFirstView = firstView && next.canFill;
    firstView = false;
    try {
      if (next.inlineFill && !picker && !review) {
        await showPicker(true);
      } else if (next.offer && !review && !picker?.explicit) {
        const focusWasInPicker = $("picker").contains(document.activeElement);
        if (picker) {
          clearPicker();
          await call("cancel-fill");
        }
        showReview(await call("review"));
        if (focusWasInPicker) $("confirmation-label").focus();
      } else if (openOnFirstView && !picker && !review) {
        await showPicker();
      }
    } catch (error) {
      showStatus(error.message);
    }
  } finally {
    refreshing = false;
  }
}

function setBusy(next) {
  busy = next;
  for (const button of document.querySelectorAll("button:not(#fill, #save)")) button.disabled = busy;
  $("fill").disabled = busy || !selectedId;
  $("save").disabled = busy || !review;
}

function showStatus(message) {
  const feedback = $("feedback");
  feedback.setAttribute("aria-live", "polite");
  feedback.textContent = message;
}

function showActionResult(feedback, message) {
  if (document.activeElement !== feedback) {
    showStatus(message);
    return;
  }
  // The confirmation control disappeared. Keep focus on the completed result.
  feedback.setAttribute("aria-live", "off");
  const result = document.createElement("h2");
  result.tabIndex = -1;
  result.textContent = message;
  feedback.replaceChildren(result);
  result.focus();
}

function act(id, operation, pendingStatus = "") {
  $(id).onclick = async event => {
    if (!event.isTrusted || busy) return;
    const feedback = $("feedback");
    showStatus(pendingStatus);
    // Keep keyboard focus in the popup while the selected action is hidden.
    if (pendingStatus) feedback.focus();
    setBusy(true);
    try {
      const message = await operation(event);
      if (pendingStatus && message) showActionResult(feedback, message);
    } catch (error) { showStatus(error.message); }
    finally {
      try { await refresh(); } catch { render({ state: "unknown" }); }
      setBusy(false);
    }
  };
}

$("item").onchange = updateAction;
$("search-logins").oninput = () => { if (picker) renderResults(); };
function toggleProfile(open) {
  $("profile-panel").hidden = !open;
  $("profile-toggle").setAttribute("aria-expanded", String(open));
}

$("profile-toggle").onclick = () => toggleProfile($("profile-panel").hidden);
for (const event of ["focusin", "click"]) {
  document.addEventListener(event, e => {
    if (!$("profile").contains(e.target)) toggleProfile(false);
  });
}
for (const item of ["vaults", "choose-vault", "account-view", "offline", "sign-out"]) {
  act(item, async () => {
    toggleProfile(false);
    clearReview();
    clearPicker();
    closeSearch();
    if (item === "choose-vault") await call("choose-vault");
    else await call("navigate", { item });
  });
}

function closeSearch() {
  directory = undefined;
  $("directory").hidden = true;
  $("site-actions").hidden = false;
  $("search-all").setAttribute("aria-expanded", "false");
  $("query").value = "";
  $("result-count").textContent = "";
  $("directory-items").replaceChildren();
}

function directoryRow(item) {
  const row = document.createElement("li");
  const button = document.createElement("button");
  button.type = "button";
  button.dataset.item = item.id;
  const mark = document.createElement("span");
  mark.className = "login-mark";
  mark.setAttribute("aria-hidden", "true");
  mark.textContent = initial(item.title);
  const summary = document.createElement("span");
  for (const [style, text] of [["result-name", item.title],
    ["result-account", [item.kind, item.username, item.site].filter(Boolean).join(" · ")]]) {
    const line = document.createElement("span");
    line.className = style;
    line.textContent = text;
    summary.append(line);
  }
  const action = document.createElement("span");
  action.textContent = "Open in vault";
  button.append(mark, summary, action);
  row.append(button);
  return row;
}

function filterDirectory() {
  if (!directory) return;
  const query = $("query").value.trim().toLowerCase();
  const results = directory.items.filter(item => [item.title, item.username, item.site]
    .some(text => text && text.toLowerCase().includes(query)));
  $("directory-items").replaceChildren(...results.map(directoryRow));
  $("result-count").textContent = results.length
    ? results.length + (results.length === 1 ? " item in " : " items in ") + view.destination
    : "No matching items in " + view.destination + ".";
}

async function dismissSearch() {
  closeSearch();
  $("search-all").focus();
  await call("close-search");
}

$("query").oninput = filterDirectory;
act("search-all", async () => {
  if (directory) return dismissSearch();
  const result = await call("directory");
  clearPicker();
  directory = result;
  $("site-actions").hidden = true;
  $("directory").hidden = false;
  $("search-all").setAttribute("aria-expanded", "true");
  filterDirectory();
  $("query").focus();
});
act("close-search", dismissSearch);
act("directory-items", async event => {
  const item = event.target.closest("button")?.dataset.item;
  if (item && directory) await call("show-item", { item, directory: directory.id });
});
document.addEventListener("keydown", event => {
  if (event.key !== "Escape") return;
  if (!$("profile-panel").hidden) {
    toggleProfile(false);
    $("profile-toggle").focus();
  } else if (directory && !busy) {
    void dismissSearch().catch(() => render({ state: "unknown" }));
  } else return;
  event.preventDefault();
});
act("start", () => call("open", { resume: true, signIn: view?.state === "signedOut" }));
act("vault", () => call("open"));
act("lock", async () => {
  await call("lock");
  clearReview();
  clearPicker();
});
act("approval", async () => {
  if (!view?.origin) return;
  const { approved, origin, pattern } = view;
  if (approved) {
    await call("disable-approval", { origin });
    return;
  }

  const id = crypto.randomUUID();
  const started = extensionApi.runtime.sendMessage({ type: "begin-site-approval", origin, id, windowId });
  // Request access in the click handler. The worker completes approval even if the browser closes this popup.
  const permission = extensionApi.permissions.request({ origins: [pattern] });
  const [result, granted] = await Promise.all([started, permission.catch(() => false)]);
  if (!granted) {
    await extensionApi.runtime.sendMessage({ type: "cancel-site-approval", id });
    showStatus("Browser site access was not granted.");
    return;
  }
  if (!result || result.error) throw new Error(result?.error ?? "Could not enable save prompts for this site.");
});
act("manual", async () => {
  await call("manual");
  showStatus("Continue in the vault tab. If the form expires, return here to start again.");
});
act("choose", () => showPicker(true));
act("cancel-fill", async () => { clearPicker(); await call("cancel-fill"); });
act("fill", async () => {
  const item = selectedId;
  if (!item) return;
  clearPicker();
  await call("fill", { item });
  return "Login filled.";
}, "Filling login…");
act("cancel", async () => { clearReview(); await call("dismiss"); showStatus("Login dismissed."); });
act("save", async () => {
  const id = $("item").value;
  // Keep the popup layout steady until the confirmed write returns.
  try {
    await call("save", { item: id });
    return id ? "Login updated." : "Login saved.";
  } finally {
    clearReview();
  }
}, "Saving login…");

void refresh().catch(() => render({ state: "unknown" }));
setInterval(() => {
  if (!busy) void refresh().catch(() => render({ state: "unknown" }));
}, 1500);
