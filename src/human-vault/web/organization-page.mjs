const byId = id => document.getElementById(id);
const endpoint = "/v1/organization";
const accessChanges = typeof BroadcastChannel === "function" ? new BroadcastChannel("openpass-offline-vault") : null;
const expired = "Your session ended. Sign in again.";
let page, session, expiry, poll, policies;
let saving = false;

const status = message => { byId("status").textContent = message; };

function clear() {
  clearTimeout(expiry);
  clearInterval(poll);
  session = policies = undefined;
  saving = false;
  byId("organization").hidden = true;
  byId("title").textContent = "Organization access";
  byId("groups").replaceChildren();
  byId("policy-empty").textContent = "";
  for (const id of ["membership-group", "policy-group", "policy-vault"]) byId(id).replaceChildren();
  for (const id of ["create-group", "membership", "policy"]) byId(id).reset();
}

function checkExpiry() {
  if (session && Date.now() >= session.expires) unavailable(expired, true);
}

async function request(path, signal, method = "GET", payload) {
  checkExpiry();
  signal.throwIfAborted();
  const headers = session ? { "X-CSRF-Token": session.csrf } : {};
  if (payload !== undefined) headers["Content-Type"] = "application/json";
  const response = await fetch(path, { method, headers, signal, cache: "no-store", redirect: "error",
    body: payload === undefined ? undefined : JSON.stringify(payload) });
  if (!response.ok) throw Object.assign(new Error("Organization request failed"), { status: response.status });
  const result = await response.json();
  checkExpiry();
  signal.throwIfAborted();
  return result;
}

function options(select, values) {
  const previous = select.value;
  select.replaceChildren(...values.map(({ id, label }) => new Option(label ?? id, id)));
  if (values.some(option => option.id === previous)) select.value = previous;
}

function currentPolicy() {
  const selected = policies?.find(vault => vault.id === byId("policy-vault").value);
  if (!selected) return;
  byId("policy-limit").value = selected.limit ?? "viewer";
  if (selected.group) byId("policy-group").value = selected.group;
  else byId("policy-group").selectedIndex = 0;
}

async function refresh(signal) {
  const { organization, groups, vaults } = await request(endpoint, signal);
  signal.throwIfAborted();
  policies = vaults;
  byId("title").textContent = "Organization access · " + organization;
  byId("groups").replaceChildren(...groups.map(({ id, members }) => {
    const row = document.createElement("li");
    row.textContent = id + " · " + (members.length ? members.join(", ") : "No members");
    return row;
  }));
  options(byId("membership-group"), groups);
  options(byId("policy-group"), groups);
  options(byId("policy-vault"), vaults.map(({ id, group, limit }) => ({
    id, label: "Shared vault " + id.slice(-8) + (group ? " · " + group + " · " + limit : " · No policy"),
  })));
  byId("membership").hidden = !groups.length;
  byId("policy").hidden = !groups.length || !vaults.length;
  byId("policy-empty").textContent = !groups.length ? "Create a group to set a policy." :
    !vaults.length ? "Create a shared vault to set its first policy." : "";
  currentPolicy();
  byId("organization").hidden = false;
}

function unavailable(message, needsSignIn) {
  const hadFocus = byId("organization").contains(document.activeElement);
  page.abort();
  clear();
  byId("sign-in").hidden = !needsSignIn;
  status(message);
  if (hadFocus && needsSignIn) byId("sign-in").querySelector("a").focus();
}

// Verify the session without repainting the forms or discarding edits in another tab.
async function confirmAdmin() {
  if (!session) return;
  const lifetime = page.signal;
  try {
    const current = await request("/v1/session", AbortSignal.any([lifetime, AbortSignal.timeout(5000)]));
    if (current.organizationAdmin && current.csrf === session?.csrf) return;
  } catch {
    // Close just this view when the original sign-in cannot be confirmed.
  }
  if (!lifetime.aborted) unavailable("This tab could not confirm its session. Reload to check the current account.", true);
}

async function start() {
  page = new AbortController();
  const lifetime = page.signal;
  const signal = AbortSignal.any([lifetime, AbortSignal.timeout(5000)]);
  try {
    const current = await request("/v1/session", signal);
    signal.throwIfAborted();
    if (!current.organizationAdmin) {
      unavailable("Organization administration is unavailable for this account.", false);
      return;
    }
    session = current;
    byId("sign-in").hidden = true;
    expiry = setTimeout(() => unavailable(expired, true), Math.max(0, current.expires - Date.now()));
    poll = setInterval(confirmAdmin, 15_000);
    await refresh(signal);
  } catch (error) {
    if (lifetime.aborted) return;
    unavailable(error.status === 401 ? "Sign in to manage organization access." :
      error.status === 403 || error.status === 423 ? "Organization administration is unavailable for this account." :
        "Could not load organization access. Try reloading the page.", error.status === 401);
  }
}

async function save(path, method, payload, message) {
  if (!session || saving) return;
  saving = true;
  const lifetime = page.signal;
  const signal = AbortSignal.any([lifetime, AbortSignal.timeout(5000)]);
  try {
    await request(endpoint + path, signal, method, payload);
    await refresh(signal);
    status(message);
  } catch (error) {
    if (lifetime.aborted) return;
    if (error.status === 401) unavailable(expired, true);
    else if (error.status === 423) unavailable("Organization administration is unavailable for this account.", false);
    else if (error.status === 403) {
      await confirmAdmin();
      if (!lifetime.aborted) status("This organization action was denied.");
    } else if (error.status === 409) status("The group already exists or the organization has reached its group limit.");
    else status("Could not confirm the change. Reload to check current access.");
  } finally {
    if (!lifetime.aborted) saving = false;
  }
}

byId("create-group").onsubmit = event => {
  event.preventDefault();
  void save("/group", "POST", { group: byId("group-id").value }, "Group created.");
};
byId("membership").onsubmit = event => {
  event.preventDefault();
  const active = event.submitter?.value !== "remove";
  void save("/membership", "PUT", { group: byId("membership-group").value, subject: byId("subject").value, active },
    active ? "Group member added." : "Group member removed.");
};
byId("policy").onsubmit = event => {
  event.preventDefault();
  void save("/policy", "PUT", {
    vault: byId("policy-vault").value, group: byId("policy-group").value, limit: byId("policy-limit").value,
  }, "Shared vault policy saved.");
};
byId("policy-vault").onchange = currentPolicy;
accessChanges?.addEventListener("message", ({ data }) => {
  if (!page || page.signal.aborted) return;
  if (data === "sign-out" || data?.type === "sign-out-start") unavailable("Organization access closed. Sign in again.", true);
  else if (data === "session-opened") void confirmAdmin();
});
window.addEventListener("focus", checkExpiry);
document.addEventListener("visibilitychange", checkExpiry);
window.addEventListener("pageshow", () => { void start(); });
window.addEventListener("pagehide", () => {
  page?.abort();
  clear();
  status("");
});
