const byId = id => document.getElementById(id);
const endpoint = "/v1/family-benefit";
const messages = {
  available: "Family benefit available.",
  unavailable: "Family benefit unavailable.",
  pending: "Family benefit offered. The personal organizer can accept it.",
  active: "Family benefit active.",
  ended: "Family benefit ended.",
};
let requestController;
let csrf;
let snapshot;

function show(message) {
  byId("status").textContent = message ?? messages[snapshot?.phase] ?? "";
  byId("sign-in").hidden = Boolean(snapshot) || Boolean(requestController);
  byId("family").hidden = snapshot?.side !== "personal";
  byId("offer").hidden = snapshot?.side !== "work" || !["available", "ended"].includes(snapshot.phase);
  byId("accept").hidden = snapshot?.side !== "personal" || snapshot.phase !== "pending";
  byId("unlink").hidden = !["pending", "active"].includes(snapshot?.phase);
  byId("unlink").textContent = snapshot?.phase === "pending" ? "Cancel offer" : "Unlink family benefit";
  for (const id of ["offer", "accept", "unlink"]) byId(id).disabled = Boolean(requestController);
}

async function request(path, signal, payload) {
  const options = { cache: "no-store", redirect: "error", signal };
  if (payload) {
    options.method = "POST";
    options.headers = { "Content-Type": "application/json", "X-CSRF-Token": csrf };
    options.body = JSON.stringify(payload);
  }
  const response = await fetch(path, options);
  if (!response.ok) throw Object.assign(new Error("Family benefit request failed"), { status: response.status });
  if (!payload) return response.json();
}

async function refresh(signal) {
  const session = await request("/v1/session", signal);
  const current = await request(endpoint, signal);
  signal.throwIfAborted();
  csrf = session.csrf;
  snapshot = current;
}

async function run(action) {
  if (requestController) return;
  const controller = new AbortController();
  const { signal } = controller;
  requestController = controller;
  if (snapshot) show();
  let message;
  try {
    if (action) await request(endpoint + "/" + action, signal, action === "offer" ? {} : { id: snapshot.id });
    await refresh(signal);
  } catch (error) {
    if (signal.aborted) return;
    if (action && [403, 409].includes(error.status)) {
      try {
        await refresh(signal);
        message = messages[snapshot.phase] + " The requested change could not be applied.";
      } catch {
        message = "Family benefit unavailable. Return to the vault to check your session.";
        snapshot = csrf = undefined;
      }
    } else {
      message = error.status === 401 ? "Sign in to view this benefit." : "Family benefit unavailable.";
      snapshot = csrf = undefined;
    }
  } finally {
    if (requestController === controller) {
      requestController = undefined;
      show(message);
    }
  }
}

for (const action of ["offer", "accept", "unlink"]) byId(action).onclick = () => run(action);

function clear(message) {
  requestController?.abort();
  requestController = snapshot = csrf = undefined;
  show(message);
}

const updates = new BroadcastChannel("openpass-offline-vault");
updates.onmessage = event => {
  if (event.data === "sign-out") clear("Sign in to view this benefit.");
};
let poll;
addEventListener("pageshow", () => {
  void run();
  poll = setInterval(() => run(), 15_000);
});
addEventListener("pagehide", () => {
  clearInterval(poll);
  clear("");
});
