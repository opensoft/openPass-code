const list = document.querySelector("#handoffs");
const status = document.querySelector("#status");
const refresh = document.querySelector("#refresh");
let active;

function clear() {
  active?.abort();
  active = undefined;
  list.replaceChildren();
}

async function json(path, signal, options) {
  const response = await fetch(path, { ...options, signal, cache: "no-store", redirect: "error" });
  if (!response.ok) throw new Error("Browser sign-in request failed");
  return response.json();
}

function render(request, csrf, signal) {
  const item = document.createElement("li");
  const agent = document.createElement("p");
  agent.textContent = request.agent + " requests to open this sign-in page";
  const site = document.createElement("p");
  site.textContent = request.site;
  const expiry = document.createElement("p");
  expiry.textContent = "Expires at " + new Date(request.expiresAt).toLocaleTimeString();
  const approve = document.createElement("button");
  approve.type = "button";
  approve.textContent = "Approve and open";
  const decline = document.createElement("button");
  decline.type = "button";
  decline.textContent = "Decline";

  async function decide(decision) {
    approve.disabled = true;
    decline.disabled = true;
    try {
      const result = await json("/v1/browser-handoff", signal, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
        body: JSON.stringify({ id: request.id, decision }),
      });
      if (signal.aborted) return;
      if (decision === "approved") {
        if (result.site !== request.site || request.action !== "open-sign-in") throw new Error("Unexpected sign-in destination");
        window.location.assign(request.site);
        return;
      }
      item.remove();
      status.textContent = "Request declined.";
    } catch {
      if (!signal.aborted) status.textContent = "The decision could not be confirmed. Refresh before trying again.";
    }
  }

  approve.addEventListener("click", () => void decide("approved"));
  decline.addEventListener("click", () => void decide("declined"));
  item.append(agent, site, expiry, approve, decline);
  list.append(item);
}

async function load() {
  clear();
  active = new AbortController();
  const { signal } = active;
  status.textContent = "Checking requests…";
  try {
    const { csrf } = await json("/v1/session", signal);
    const requests = await json("/v1/browser-handoff", signal);
    if (signal.aborted) return;
    for (const request of requests) render(request, csrf, signal);
    status.textContent = requests.length ? "" : "No pending requests.";
  } catch {
    if (!signal.aborted) status.textContent = "Requests are unavailable. Check your vault session and refresh.";
  }
}

refresh.addEventListener("click", load);
window.addEventListener("pageshow", load);
window.addEventListener("pagehide", clear);
if (typeof BroadcastChannel === "function") {
  const channel = new BroadcastChannel("openpass-offline-vault");
  channel.addEventListener("message", ({ data }) => {
    if (data === "sign-out" || data === "lock" || (data?.type === "travel" && data.restricted)) {
      clear();
      status.textContent = "Requests cleared. Return to your vault before reviewing them again.";
    }
  });
}
