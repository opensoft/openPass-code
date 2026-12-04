const list = document.querySelector("#partners");
const status = document.querySelector("#status");
let active;

function clear() {
  active?.abort();
  active = undefined;
  list.replaceChildren();
}

function request(path, signal, options) {
  return fetch(path, { ...options, redirect: "error", cache: "no-store", signal });
}

function render(integration, csrf, signal) {
  const item = document.createElement("li");
  const name = document.createElement("h2");
  name.textContent = integration.id;
  const scope = document.createElement("p");
  scope.textContent = integration.operations.map(operation => operation === "events" ? "Redacted events" : "Directory status").join(", ");
  const state = document.createElement("p");
  const change = document.createElement("button");
  change.type = "button";

  function show() {
    const approved = integration.status === "approved";
    const inactiveLabel = integration.status === "revoked" ? "Revoked" : "Awaiting approval";
    state.textContent = approved ? "Approved" : inactiveLabel;
    change.textContent = approved ? "Revoke access" : "Approve access";
    change.setAttribute("aria-label", change.textContent + " for " + integration.id);
  }

  change.addEventListener("click", async () => {
    change.disabled = true;
    try {
      const { id, version, revision } = integration;
      const decision = integration.status === "approved" ? "revoke" : "approve";
      const response = await request("/v1/organization/partners", AbortSignal.any([signal, AbortSignal.timeout(8000)]), {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
        body: JSON.stringify({ id, version, revision, decision }),
      });
      if (!response.ok) throw new Error("Partner access update failed");
      integration = await response.json();
      signal.throwIfAborted();
      show();
      change.disabled = false;
      change.focus();
      status.textContent = decision === "approve" ? "Partner access approved." : "Partner access revoked.";
    } catch {
      if (!signal.aborted) status.textContent = "Could not confirm the decision. Refresh integrations before trying again.";
    }
  });

  show();
  item.append(name, scope, state, change);
  list.append(item);
}

async function refresh() {
  clear();
  active = new AbortController();
  const lifetime = active.signal;
  const signal = AbortSignal.any([lifetime, AbortSignal.timeout(8000)]);
  status.textContent = "Checking integrations…";
  try {
    const session = await request("/v1/session", signal);
    if (!session.ok) throw new Error("Session unavailable");
    const { csrf } = await session.json();
    const response = await request("/v1/organization/partners", signal);
    if (!response.ok) throw new Error("Integrations unavailable");
    const partners = await response.json();
    signal.throwIfAborted();
    for (const partner of partners) render(partner, csrf, lifetime);
    status.textContent = partners.length ? "" : "No partner integrations are configured.";
  } catch {
    if (!lifetime.aborted) {
      status.textContent = "Integrations are unavailable. Check your organization session and refresh.";
    }
  }
}

document.querySelector("#refresh").addEventListener("click", refresh);
window.addEventListener("pageshow", refresh);
window.addEventListener("pagehide", clear);
const changes = new BroadcastChannel("openpass-offline-vault");
changes.addEventListener("message", ({ data }) => {
  if (data !== "sign-out") return;
  clear();
  status.textContent = "Signed out of openPass.";
});
