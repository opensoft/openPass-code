const $ = id => document.getElementById(id);
const port = chrome.runtime.connect({ name: "openpass-popup" });
const pending = new Map();
let view;
let review;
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
  $("approval").textContent = next.approved ? "Disable save prompts" : "Enable save prompts";
  $("review").hidden = !next.offer || Boolean(review);
  if (review && (!next.offer || next.origin !== review.origin)) {
    clearReview();
    $("feedback").textContent = "The form or vault changed. Start again from the login page.";
  }
}

port.onDisconnect.addListener(() => {
  for (const resolve of pending.values()) resolve({ error: "The vault connection closed. Reopen the popup." });
  pending.clear();
  clearReview();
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

async function refresh() {
  render(await call("view"));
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
act("start", () => call("open", { signIn: view?.state === "signedOut" }));
act("vault", () => call("open"));
act("lock", async () => { await call("lock"); clearReview(); });
act("approval", async () => {
  if (!view?.origin) return;
  const { approved, origin, pattern } = view;
  if (!approved && !await chrome.permissions.request({ origins: [pattern] })) {
    $("feedback").textContent = "Chrome site access was declined.";
    return;
  }
  await call("approve", { approved: !approved, origin });
});
act("manual", async () => {
  await call("manual");
  $("feedback").textContent = "Continue in the vault tab. If the form expires, return here to start again.";
});
act("review", async () => showReview(await call("review")));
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
