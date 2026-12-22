// This controller never receives the vault, a passphrase or an unlock callback.
export function accountDevices({ post, native, run, bar, accessChanged, signedOut, travelDenied, verificationFailure }) {
  const el = id => document.getElementById(id);
  const modal = el("account-registration");
  const removal = el("account-removal");
  const name = el("account-device-name");
  const list = el("account-device-list");
  const interval = 15_000;
  let revision = 0;
  let inventoryRead = 0;
  let timer;
  let allowed = false;
  let verified = false;
  let scope;
  let local;
  let target;
  let label;

  async function suggestName() {
    const current = revision;
    let suggestion;
    try {
      suggestion = (await native("suggestName", {})).name;
    } catch { /* Earlier clients can register with the editable fallback. */ }
    if (!suggestion) {
      try {
        const hints = await navigator.userAgentData?.getHighEntropyValues(["model"]);
        suggestion = hints?.model;
      } catch { /* Model hints can also be restricted. */ }
    }
    if (current !== revision || !allowed || local || !scope || modal.open) return;
    name.value = String(suggestion || "").normalize("NFC")
      .replace(/['’]/g, "").replace(/[^\p{L}\p{N} ._-]+/gu, " ").replace(/\s+/g, " ")
      .slice(0, 48).replace(/[\uD800-\uDBFF]$/, "").trim() || "Android phone";
    modal.showModal();
  }

  function invalidate() {
    revision++;
    inventoryRead++;
    clearTimeout(timer);
    verified = false;
    local = scope = target = label = undefined;
    modal.close();
    removal.close();
    name.value = "";
    name.setCustomValidity("");
    list.replaceChildren();
    el("account-phones").hidden = true;
    el("account-remove-name").textContent = "";
    bar.reset();
  }

  function showFailure(reason) {
    bar.show(reason, reason === "hardware" ? undefined : reload);
  }

  function stop(error) {
    invalidate();
    if (error?.statusCode === 401) return signedOut();
    if (error?.statusCode === 423) return travelDenied(error);
    const reason = verificationFailure(error);
    showFailure(reason);
    accessChanged(false, reason);
  }

  // Account inventory can change on another phone while this one stays open.
  // A read must neither extend verification nor replace a newer signed result.
  async function refreshInventory() {
    if (!allowed || !scope) return;
    const request = ++inventoryRead;
    const current = () => request === inventoryRead && el("profile-view").open;
    list.replaceChildren();
    const help = el("account-phone-help");
    help.textContent = "Checking account devices…";
    try {
      const result = await post("account_list");
      if (!current()) return;
      if (result.scope !== scope || (local && !result.devices.some(item => item.id === local.id))) {
        return stop({ statusCode: 403 });
      }
      showPhones(result.devices);
    } catch (error) {
      if (!current()) return;
      if ([401, 403, 423].includes(error?.statusCode)) return stop(error);
      help.textContent = "Could not load devices. Check your connection and reopen Account.";
    }
  }

  function showPhones(devices) {
    label = devices.find(item => item.id === local?.id)?.label;
    inventoryRead++;
    list.replaceChildren();
    el("account-phones").hidden = false;
    el("account-phone-help").textContent = verified
      ? "Removing a phone ends its account sessions and all linked vault permissions."
      : "Verify this phone to manage your account devices.";
    for (const item of devices) {
      const row = document.createElement("li");
      const label = document.createElement("strong");
      label.textContent = item.label + (item.id === local?.id ? " (this phone)" : "");
      row.append(label);
      if (verified) {
        const button = document.createElement("button");
        button.type = "button";
        button.textContent = "Remove from account";
        button.onclick = () => {
          target = item;
          el("profile-view").close();
          el("account-remove-name").textContent = "Remove “" + item.label + "” from your account?";
          removal.showModal();
        };
        row.append(button);
      }
      list.append(row);
    }
  }

  async function reload() {
    invalidate();
    if (!allowed) return;
    if (!navigator.onLine) return stop();
    bar.show("checking");
    const started = revision;
    try {
      const result = await post("account_list");
      if (started !== revision) return;
      const key = await native("lookup", { scope: result.scope });
      if (started !== revision) return;
      scope = result.scope;
      local = key.id && result.devices.some(d => d.id === key.id) ? key : undefined;
      showPhones(result.devices);
      if (local) bar.show("registered", verify);
      else bar.show(result.devices.length ? "otherRegistration" : "unregistered", suggestName);
    } catch (error) {
      if (started === revision) stop(error);
    }
  }

  async function check() {
    if (!allowed || !verified || !local) return;
    clearTimeout(timer);
    const started = ++revision;
    bar.rechecking();
    try {
      const result = await post("account_check", { id: local.id });
      if (started !== revision) return;
      if (result.scope !== scope || !navigator.onLine) return stop();
      schedule();
    } catch (error) {
      if (started === revision) stop(error);
    }
  }

  function schedule() {
    bar.verified(check, interval);
    timer = setTimeout(check, interval);
  }

  function confirm(action) {
    return run(async active => {
      const registering = action === "account_register";
      const removing = action === "account_retire";
      if (!allowed || !scope || (removing && (!verified || !target))) return;
      const label = name.value.trim();
      const victim = target;
      if (registering && (!label || !/^[\p{L}\p{N} ._-]{1,48}$/u.test(label))) {
        name.setCustomValidity("Use letters, numbers, spaces, dots, hyphens or underscores.");
        name.reportValidity();
        return;
      }
      if (registering) modal.close();
      if (removing) removal.close();
      clearTimeout(timer);
      const started = ++revision;
      const current = () => started === revision && active() && allowed && navigator.onLine;
      bar.show("checking");
      try {
        const key = registering ? await native("create", { scope }) : local;
        if (!current()) return;
        const { id, signing } = key;
        const payload = registering ? { id, label, signing } : removing ? { id, target: victim.id } : { id };
        const challenge = await post(action, payload);
        if (!current()) return;
        if (challenge.scope !== scope || challenge.id !== id) throw new Error("Device changed");
        const { proof } = await native("verifyOnly", { scope, id, nonce: challenge.nonce });
        if (!current()) return;
        const result = await post(removing ? "account_remove" : "account_confirm",
          { ticket: challenge.ticket, proof });
        if (!current()) return;
        if (removing) {
          if (result.removed !== victim.id) throw new Error("Removal changed");
          if (victim.id === id) return signedOut();
        } else if (result.scope !== scope || result.id !== id) throw new Error("Registration changed");
        const inventory = await post("account_list");
        if (!current()) return;
        if (inventory.scope !== scope || !inventory.devices.some(d => d.id === id)) throw new Error("Registration missing");
        local = key;
        verified = true;
        name.value = "";
        target = undefined;
        showPhones(inventory.devices);
        schedule();
        accessChanged(true);
      } catch (error) {
        if (started === revision) stop(error);
      }
    }, "Could not confirm this phone. Try again.");
  }

  const verify = confirm("account_verify");
  name.oninput = () => name.setCustomValidity("");
  el("register-phone").onsubmit = confirm("account_register");
  el("remove-account-device").onclick = confirm("account_retire");
  el("cancel-registration").onclick = () => modal.close();
  el("cancel-account-removal").onclick = () => removal.close();
  window.addEventListener("offline", () => { if (allowed) stop(); });
  window.addEventListener("online", () => { if (allowed && !verified) void reload(); });

  return {
    verified: () => verified,
    device: () => verified && local && label ? { id: local.id, label } : undefined,
    refreshInventory,
    configure(enabled, keep, failure) {
      allowed = enabled;
      if (!enabled) invalidate();
      else if (failure) {
        // Locking after a failed check must not automatically reload and hide the reason.
        invalidate();
        showFailure(failure);
      } else if (keep && verified) void check();
      else void reload();
    },
  };
}
