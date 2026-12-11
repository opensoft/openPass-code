const extensionApi = globalThis.browser?.runtime?.getBrowserInfo ? globalThis.browser : globalThis.chrome;
const $ = id => document.getElementById(id);
const port = extensionApi.runtime.connect({ name: "openpass-popup" });
const pending = new Map();
let view;
let review;
let picker;
let fetchingPicker = false;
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
    port.postMessage({ id, type, ...fields });
  });
}

port.onMessage.addListener(({ id, result }) => {
  pending.get(id)?.(result);
  pending.delete(id);
});

function render(next) {
  const label = { signedOut: "Signed out", locked: "Vault locked", unlocked: "Vault unlocked" };
  view = next;
  $("state-label").textContent = label[next.state] ?? "Vault status unavailable";
  $("lock-icon").textContent = next.state === "unlocked" ? "🔓" : "🔒";
  $("vault-state").dataset.state = next.state;
  $("start").hidden = !label[next.state] || next.state === "unlocked";
  $("start").textContent = next.state === "signedOut" ? "Sign in" : "Unlock";
  $("lock").hidden = next.state !== "unlocked";
  $("site").hidden = !next.origin;
  $("origin").textContent = next.origin ?? "";
  $("approval").setAttribute("aria-checked", String(Boolean(next.approved)));
  $("approval-state").textContent = next.approved ? "On" : "Off";
  $("review").hidden = !next.offer || Boolean(review);
  $("choose").hidden = !next.canFill || Boolean(picker);
  $("manual").hidden = !next.formTools;
  if (picker && (!next.canFill || next.origin !== picker.origin)) clearPicker();
  if (review && (!next.offer || next.origin !== review.origin)) {
    clearReview();
    $("feedback").textContent = "The form or vault changed. Start again from the login page.";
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
  $("item").replaceChildren(new Option("New login", ""));
}

function showReview(result) {
  review = result;
  $("review").hidden = true;
  $("review-origin").textContent = result.origin;
  $("account").textContent = result.username ? "Account: " + result.username : "No username on this form";
  for (const item of result.items) $("item").add(new Option(item.title + " · " + item.username, item.id));
  if (result.items.length === 1) $("item").value = result.items[0].id;
  $("update-label").hidden = !result.items.length;
  updateAction();
  $("confirmation").hidden = false;
  $("save").focus();
}

function updateAction() {
  $("save").textContent = $("item").value ? "Update login" : "Save login";
}

function clearPicker() {
  picker = undefined;
  $("picker").hidden = true;
  $("fill-item").replaceChildren();
}

async function showPicker() {
  if (fetchingPicker) return;
  fetchingPicker = true;
  try {
    picker = await call("picker");
    clearReview();
    $("choose").hidden = true;
    $("fill-origin").textContent = picker.origin;
    const options = picker.items.map(item => new Option(
      item.username ? item.title + " · " + item.username : item.title, item.id));
    const placeholder = new Option("Choose a login", "", false, options.length > 1);
    placeholder.disabled = true;
    $("fill-item").replaceChildren(...(options.length > 1 ? [placeholder, ...options] : options));
    $("fill-item-label").hidden = !options.length;
    $("fill-item").hidden = !options.length;
    $("fill").hidden = !options.length;
    $("fill").disabled = options.length !== 1;
    $("no-items").hidden = Boolean(options.length);
    $("picker").hidden = false;
    $(options.length ? "fill-item" : "cancel-fill").focus();
  } finally {
    fetchingPicker = false;
  }
}

async function refresh() {
  const next = await call("view");
  render(next);
  if (next.inlineFill && !picker) {
    try { await showPicker(); }
    catch (error) { $("feedback").textContent = error.message; }
  }
}

function act(id, operation) {
  $(id).onclick = async event => {
    if (!event.isTrusted || busy) return;
    busy = true;
    $(id).disabled = true;
    $("feedback").textContent = "";
    try { await operation(); }
    catch (error) { $("feedback").textContent = error.message; }
    finally {
      $(id).disabled = false;
      try { await refresh(); } catch { render({ state: "unknown" }); }
      busy = false;
    }
  };
}

$("item").onchange = updateAction;
$("fill-item").onchange = () => { $("fill").disabled = !$("fill-item").value; };
act("start", () => call("open", { signIn: view?.state === "signedOut" }));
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
  const started = extensionApi.runtime.sendMessage({ type: "begin-site-approval", origin, id });
  // Request access in the click handler. The worker completes approval even if the browser closes this popup.
  const permission = extensionApi.permissions.request({ origins: [pattern] });
  const [result, granted] = await Promise.all([started, permission.catch(() => false)]);
  if (!granted) {
    await extensionApi.runtime.sendMessage({ type: "cancel-site-approval", id });
    $("feedback").textContent = "Browser site access was not granted.";
    return;
  }
  if (!result || result.error) throw new Error(result?.error ?? "Could not enable save prompts for this site.");
});
act("manual", async () => {
  await call("manual");
  $("feedback").textContent = "Continue in the vault tab. If the form expires, return here to start again.";
});
act("choose", showPicker);
act("cancel-fill", async () => { clearPicker(); await call("cancel-fill"); });
act("fill", async () => {
  const item = $("fill-item").value;
  clearPicker();
  await call("fill", { item });
  $("feedback").textContent = "Login filled.";
  $("feedback").tabIndex = -1;
  $("feedback").focus();
});
act("review", async () => {
  clearPicker();
  await call("cancel-fill");
  showReview(await call("review"));
});
act("cancel", async () => { clearReview(); await call("dismiss"); $("feedback").textContent = "Login dismissed."; });
act("save", async () => {
  const id = $("item").value;
  clearReview();
  await call("save", { item: id });
  $("feedback").textContent = id ? "Login updated." : "Login saved.";
  $("feedback").tabIndex = -1;
  $("feedback").focus();
});

void refresh().catch(() => render({ state: "unknown" }));
setInterval(() => {
  if (!busy) void refresh().catch(() => render({ state: "unknown" }));
}, 1500);
