const byId = id => document.getElementById(id);
const endpoint = "/v1/family";
const signIn = "Sign in to check family access.";
const expired = "Your session ended. Sign in to check family access.";
const changes = typeof BroadcastChannel === "function" ? new BroadcastChannel("openpass-offline-vault") : null;
let pending;
let session;
let displayed;
let snapshot;
let expiry;

function status(message) {
  byId("status").textContent = message;
}

function clear() {
  clearTimeout(expiry);
  session = displayed = snapshot = undefined;
  byId("family").hidden = true;
  byId("accept").hidden = true;
  byId("organizer").hidden = true;
  byId("membership").textContent = "";
  byId("invite").reset();
  byId("members").replaceChildren();
}

function endSession(message) {
  const hadFocus = byId("family").contains(document.activeElement);
  pending?.abort();
  pending = undefined;
  clear();
  status(message);
  byId("sign-in").hidden = false;
  if (hadFocus) byId("sign-in").querySelector("a").focus();
}

function checkExpiry() {
  if (session && Date.now() >= session.expires) {
    endSession(expired);
  }
}

async function request(path, signal, payload) {
  checkExpiry();
  signal.throwIfAborted();
  // Only the initial session lookup can rely on the cookie alone.
  const headers = session ? { "X-CSRF-Token": session.csrf } : {};
  const options = { cache: "no-store", redirect: "error", signal, headers };
  if (payload) {
    options.method = "POST";
    options.headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(payload);
  }
  const response = await fetch(path, options);
  if (!response.ok) throw Object.assign(new Error("Family request failed"), { status: response.status });
  const result = await response.json();
  checkExpiry();
  signal.throwIfAborted();
  return result;
}

function mutate(action, payload) {
  if (!session) return;
  return run(async signal => {
    try {
      await request(endpoint + "/" + action, signal, payload);
    } catch (error) {
      if (![403, 409].includes(error.status)) throw error;
      await refresh(signal);
      status(error.status === 403 ? "This family action was denied." : "The family roster changed. Check its current state.");
      return;
    }
    await refresh(signal);
    byId("invite").reset();
    status({
      invite: "Invitation created for the account.", accept: "Invitation accepted.", remove: "Access removed.",
      promote: "Organizer role granted.", demote: "Organizer role removed.",
    }[action]);
  }, true);
}

function memberRow(member) {
  const row = document.createElement("li");
  const label = document.createElement("p");
  label.textContent = member.subject + " · " + (member.role ?? "Invitation pending");
  row.append(label);
  function addButton(text, action) {
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = text;
    button.setAttribute("aria-label", text + " for " + member.subject);
    button.onclick = () => mutate(action, { id: member.id });
    row.append(button);
  }
  if (member.role) addButton(member.role === "organizer" ? "Make member" : "Make organizer",
    member.role === "organizer" ? "demote" : "promote");
  addButton(member.role ? "Remove member" : "Cancel invitation", "remove");
  return row;
}

async function refresh(signal) {
  const current = await request(endpoint, signal);
  signal.throwIfAborted();
  const serialized = JSON.stringify(current);
  if (serialized === displayed) return;
  const organizer = current.role === "organizer";
  const focusedRoster = byId(organizer ? "members" : "organizer").contains(document.activeElement);
  if (!organizer && snapshot?.role === "organizer") {
    byId("invite").reset();
    status("Your organizer access has ended.");
  }
  displayed = serialized;
  snapshot = current;
  byId("membership").textContent = `Family ${current.family} · ${current.role ??
    (current.invitation ? "Invitation pending" : "No active membership")}`;
  byId("accept").hidden = !current.invitation;
  byId("organizer").hidden = !organizer;
  byId("members").replaceChildren(...current.members.map(memberRow));
  byId("family").hidden = false;
  if (focusedRoster) byId("status").focus();
}

async function run(operation, moveFocus = false) {
  if (pending) return;
  const controller = new AbortController();
  pending = controller;
  const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(5000)]);
  try {
    await operation(signal);
  } catch (error) {
    if (controller.signal.aborted) return;
    if (error.status === 401) return endSession(signIn);
    clear();
    byId("sign-in").hidden = true;
    status(error.status === 403 || error.status === 423
      ? "Family access is unavailable for this account." : "Could not load family access. Try reloading the page.");
  } finally {
    if (pending === controller) pending = undefined;
    if (moveFocus && !controller.signal.aborted) byId("status").focus();
  }
}

function update() {
  return run(async signal => {
    if (!session) {
      const current = await request("/v1/session", signal);
      signal.throwIfAborted();
      byId("sign-in").hidden = true;
      if (!current.familyAvailable) {
        status("Family access is unavailable for this account.");
        return;
      }
      session = current;
      status("");
      expiry = setTimeout(() => endSession(expired), Math.max(0, session.expires - Date.now()));
    }
    await refresh(signal);
  });
}

byId("invite").onsubmit = event => {
  event.preventDefault();
  void mutate("invite", { subject: byId("subject").value });
};
byId("accept").onclick = () => {
  if (snapshot?.invitation) void mutate("accept", { id: snapshot.invitation.id });
};
changes?.addEventListener("message", async ({ data }) => {
  if (data === "sign-out" || data?.type === "sign-out-start") {
    endSession(signIn);
  } else if (data === "session-opened" && session) {
    // Opening another view of this same session should preserve an unfinished invitation.
    const previous = session;
    try {
      const current = await request("/v1/session", AbortSignal.timeout(5000));
      if (current.csrf === previous.csrf) return;
    } catch {
      // An unconfirmed roster must close without signing out the replacement account.
    }
    if (session === previous) endSession("The session changed or could not be confirmed. Reload to check the current account.");
  }
});
window.addEventListener("focus", checkExpiry);
document.addEventListener("visibilitychange", checkExpiry);
let poll;
window.addEventListener("pageshow", () => {
  void update();
  poll = setInterval(() => { if (session) void update(); }, 15_000);
});
window.addEventListener("pagehide", () => {
  clearInterval(poll);
  pending?.abort();
  pending = undefined;
  clear();
  status("");
});
