const byId = id => document.getElementById(id);
const endpoint = "/v1/family-benefit";
const messages = {
  unpaired: "No work and personal accounts are linked.",
  available: "Family benefit available.",
  unavailable: "Family benefit unavailable.",
  pending: "Family benefit offered. The personal organizer can accept it.",
  active: "Family benefit active.",
  ended: "Family benefit ended.",
};
let requestController;
let csrf;
let snapshot;
let issuedCode;
let issuedUntil;

function show(message) {
  byId("status").textContent = message ?? messages[snapshot?.phase] ?? "";
  byId("sign-in").hidden = Boolean(snapshot) || Boolean(requestController);
  byId("family").hidden = snapshot?.side !== "personal";
  byId("offer").hidden = snapshot?.side !== "work" || !["available", "ended"].includes(snapshot.phase);
  byId("accept").hidden = snapshot?.side !== "personal" || snapshot.phase !== "pending";
  byId("unlink").hidden = !["pending", "active"].includes(snapshot?.phase);
  byId("unlink").textContent = snapshot?.phase === "pending" ? "Cancel offer" : "Unlink family benefit";
  byId("pair-work").hidden = snapshot?.side !== "work" || snapshot.phase !== "unpaired";
  byId("pair-personal").hidden = snapshot?.side !== "personal" || snapshot.phase !== "unpaired";
  byId("pair-unlink").hidden = snapshot?.pairing !== "self-service";
  const codeVisible = !byId("pair-work").hidden && issuedCode && issuedUntil > Date.now();
  byId("pair-code").hidden = !codeVisible;
  byId("pair-copy").hidden = !codeVisible;
  byId("pair-code").textContent = codeVisible
    ? `Pairing code: ${issuedCode}. Expires in ten minutes. Enter it while signed into the personal account.` : "";
  for (const id of ["offer", "accept", "unlink", "pair-issue", "pair-copy", "pair-redeem", "pair-unlink"]) {
    byId(id).disabled = Boolean(requestController);
  }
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
  return response.json();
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
    if (action === "pair") {
      const result = await request(endpoint + "/pair", signal, {});
      issuedCode = result.code;
      issuedUntil = result.expiresAt;
    } else if (action === "redeem") {
      await request(endpoint + "/pair/redeem", signal, { code: byId("pair-input").value.trim() });
      byId("pair-input").value = "";
    } else if (action === "unpair") {
      await request(endpoint + "/pair/unlink", signal, {});
      issuedCode = issuedUntil = undefined;
    } else if (action) {
      await request(endpoint + "/" + action, signal, action === "offer" ? {} : { id: snapshot.id });
    }
    await refresh(signal);
  } catch (error) {
    if (signal.aborted) return;
    if (action && [403, 409].includes(error.status)) {
      try {
        await refresh(signal);
        message = action === "redeem"
          ? "That pairing code could not be used. Check it or ask the work account for a new code."
          : messages[snapshot.phase] + " The requested change could not be applied.";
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
byId("pair-issue").onclick = () => run("pair");
byId("pair-copy").onclick = async () => {
  if (!issuedCode || issuedUntil <= Date.now()) return;
  try {
    await navigator.clipboard.writeText(issuedCode);
    show("Pairing code copied. Enter it while signed into the personal account.");
  } catch {
    show("Could not copy the code. Select it on this page and copy it manually.");
  }
};
byId("pair-unlink").onclick = () => run("unpair");
byId("pair-personal").onsubmit = event => {
  event.preventDefault();
  void run("redeem");
};

function clear(message) {
  requestController?.abort();
  requestController = snapshot = csrf = issuedCode = issuedUntil = undefined;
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
