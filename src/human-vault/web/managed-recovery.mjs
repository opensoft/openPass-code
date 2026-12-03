export function hasRecoveryKit(vault) {
  return Boolean(vault?.recoveryKitActive || vault?.key.recovery);
}

export function createRecoveryControls({ api, run, status, currentVault }) {
  const byId = id => document.getElementById(id);
  const route = "/v1/recovery-requests";
  let state;

  function matchingRequest(key) {
    const request = state?.own;
    return request && request.generation === key?.rotation?.generation && request.expiresAt > Date.now() ? request : null;
  }

  function approvedId(key) {
    const request = matchingRequest(key);
    if (request?.state === "approved") return request.id;
  }

  function canRecover(vault) {
    return Boolean(hasRecoveryKit(vault) && state && (!state.managed || approvedId(vault.key)));
  }

  function renderOwner(vault) {
    const hasKit = hasRecoveryKit(vault);
    const request = matchingRequest(vault?.key);
    byId("managed-recovery").hidden = !hasKit || state?.managed === false;
    byId("recovery-form").hidden = !canRecover(vault);
    byId("request-recovery").hidden = !state?.managed || Boolean(request);
    let message = "Check whether this account can recover.";
    if (state?.managed) message = "Ask an authorized approver in your group before using your emergency kit.";
    if (request?.state === "pending") message = "Waiting for recovery approval.";
    if (request?.state === "approved") message = "Recovery approved. Use your emergency kit below.";
    byId("managed-recovery-status").textContent = message;
  }

  function renderApprovals() {
    byId("review-recovery").hidden = !state?.mayReview;
    const rows = (state?.pending ?? []).map(request => {
      const row = document.createElement("li");
      const approve = document.createElement("button");
      approve.type = "button";
      approve.textContent = "Approve recovery for " + request.subject;
      approve.onclick = run(async active => {
        await api("/v1/recovery-requests/approve", { method: "POST", payload: { id: request.id } });
        await refresh(active);
        if (active()) {
          status("Recovery approved.");
          byId("refresh-recovery-requests").focus();
        }
      }, "Could not approve the request. Refresh the recovery queue.");
      row.append(approve);
      return row;
    });
    byId("review-recovery-empty").hidden = rows.length !== 0;
    byId("review-recovery-list").replaceChildren(...rows);
  }

  async function refresh(active) {
    const incoming = await api(route);
    if (!active()) return;
    state = incoming;
    renderApprovals();
    renderOwner(currentVault());
  }

  function clear() {
    state = undefined;
    byId("review-recovery").open = false;
    renderApprovals();
    renderOwner(undefined);
  }

  byId("request-recovery").onclick = run(async active => {
    await api(route, { method: "POST", payload: {} });
    await refresh(active);
    if (active()) byId("refresh-recovery-status").focus();
  }, "Could not request recovery approval.");

  const checkStatus = run(async active => refresh(active), "Could not check recovery status.");
  byId("refresh-recovery-status").onclick = checkStatus;
  byId("refresh-recovery-requests").onclick = run(async active => {
    await refresh(active);
    if (active()) status("Recovery requests refreshed.");
  }, "Could not refresh recovery requests.");
  return { refresh, clear, renderOwner, approvedId, canRecover };
}
