import { accountDevices } from "./account-devices.mjs";
import { openVaultMaterial, prepareKitFromMaterial } from "./crypto.mjs";
import { approveDevice, confirmAgreement, openDevice, pairingCode, signRemoval, signPersonalApproval } from "./device-crypto.mjs";
import { deviceStatus } from "./device-status.mjs";

const accessCheckMs = 15_000;
const el = id => document.getElementById(id);
const bridge = globalThis.openPassDevice;
const calls = new Map();
class UnsupportedHardware extends Error {}
class SignInFailure extends Error {}
const signInNotices = new Map([
  ["cancelled", "Sign-in cancelled. Tap Sign in to try again."],
  ["link", "The browser could not verify the openPass link. If this continues, contact support."],
  ["link-timeout", "The browser timed out verifying the openPass link. Check your connection and try again."],
  ["response", "openPass could not confirm the sign-in response. Start sign-in again from this app."],
  ["browser", "Could not open a browser. Check that a browser is enabled and try again."],
  ["expired", "Sign-in expired. Tap Sign in to start again."],
]);
const hardwareHint = "Trusted-device unlock is unavailable because this phone lacks the required secure hardware. Use your vault passphrase.";
const accountBridge = globalThis.openPassAccount;
for (const channel of [bridge, accountBridge]) if (channel) channel.onmessage = ({ data }) => {
  const { request, value, unavailable } = JSON.parse(data);
  if (calls.get(request)?.channel === channel) calls.get(request)(value, unavailable);
};

function native(action, input = {}, timeout = 90_000, channel = bridge) {
  const request = crypto.randomUUID();
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => calls.get(request)?.(null, "expired"), timeout);
    calls.set(request, (value, unavailable) => {
      clearTimeout(timer);
      calls.delete(request);
      if (action === "login" && signInNotices.has(unavailable)) {
        reject(new SignInFailure(signInNotices.get(unavailable)));
      } else if (unavailable === "hardware") reject(new UnsupportedHardware());
      else if (value) resolve(value);
      else reject(new Error("Device verification unavailable"));
    });
    calls.get(request).channel = channel;
    try { channel.postMessage(JSON.stringify({ action, request, ...input })); }
    catch { calls.get(request)(); }
  });
}

function matchesProof(pair, proven) {
  return ["scope", "id", "label", "signing", "agreement", "ticket", "expires"]
    .every(field => pair[field] === proven?.[field]);
}

export function deviceControls({ api, run, status, currentVault, currentKey, unlocked, lock, signedOut, travelDenied }) {
  const post = (action, payload = {}) => api("/v1/trusted-devices/" + action, { method: "POST", payload });
  const bar = deviceStatus();
  const account = accountBridge && bridge && accountDevices({
    post, native: (action, input) => native(action, input, action === "suggestName" ? 1500 : 90_000, accountBridge),
    run, bar, signedOut, travelDenied, accessChanged, verificationFailure,
  });
  // The account owns the status bar on current phones. Vault checks still
  // enforce their separate online deadline and lock on denial.
  const verification = account ? null : bar;
  const toggle = el("personal-switch");
  const note = el("permission-note");
  function permission(available = false) {
    const phone = account?.device();
    el("kit-phone-option").hidden = !available || !local?.linked || !phone || !currentKey() || !enabled || !navigator.onLine;
    el("personal-permission").hidden = !account || !currentKey() || !enabled;
    el("permission-phone").textContent = phone?.label || "This phone";
    toggle.disabled = !available || !phone || !currentKey() || !enabled || !navigator.onLine;
    toggle.setAttribute("aria-checked", String(Boolean(local)));
    el("permission-state").textContent = local ? "On" : "Off";
    if (!phone) note.textContent = "Verify this phone before changing Personal access.";
    else if (!available) note.textContent = "Refresh devices to check Personal access.";
    else note.textContent = local
      ? "Turning this off ends this phone’s linked sessions. The phone stays registered."
      : "Confirm on this phone to enable unlock for Personal only.";
  }
  if (account) {
    el("device-label").readOnly = true;
    el("profile-devices").textContent = "Manage Personal permissions";
    el("device-heading").textContent = "Authorize Personal";
    el("device-enroll").querySelector("button").textContent = "Confirm phone for Personal";
    el("device-settings").querySelector("summary").textContent = "Trusted devices for Personal";
    el("remove-confirm").textContent = "Remove Personal access and end vault sessions";
  }
  function accessChanged(verified, reason) {
    if (!enabled) return;
    if (!verified) {
      if (watching !== undefined || unlocking) {
        lock("Account verification ended. Personal locked.", { deviceFailure: reason });
        return;
      }
      // A lock may have started a Personal check without scheduling its
      // next poll yet. Discard that response if account verification ends.
      stopChecks();
      version++;
      local = undefined;
      permission();
      resetPairing();
      for (const id of ["ask-device", "add-device", "device-unlock"]) el(id).hidden = true;
      el("device-hint").textContent = reason === "hardware" ? hardwareHint
        : "Verify your phone above or use your vault passphrase.";
      return;
    }
    refreshInBackground(() => enabled && account.verified(), () => status("Could not refresh Personal permissions."));
  }
  const defaultHelp = el("device-help").textContent;
  let enabled = false;
  let version = 0;
  let scope;
  let local;
  let candidate;
  let pending;
  let approval;
  let localExpiry;
  let watching;
  let checkedDevice;
  let monitor = 0;
  function stopChecks() {
    monitor++;
    checkedDevice = undefined;
    clearTimeout(watching);
    watching = undefined;
  }
  let unlocking = false;
  const refreshButton = el("list-devices");
  const refreshStatus = el("device-refresh-status");
  const refreshTime = el("device-refresh-time");
  const inventory = el("device-list");
  let feedbackTimer;
  let removing;
  function cancelRemoval() {
    removing = undefined;
    inventory.after(el("confirm-removal"));
    el("confirm-removal").hidden = true;
    el("removal-label").textContent = "";
  }
  el("remove-cancel").onclick = () => {
    const button = el("confirm-removal").closest("li")?.querySelector("button");
    cancelRemoval();
    button?.focus();
  };
  el("remove-confirm").onclick = run(async active => {
    const id = removing;
    cancelRemoval();
    if (id) await remove(active, id);
  }, "Could not remove the device. Refresh and try again.");
  const unavailable = "Device unlock is unavailable. Use your vault passphrase or an active emergency kit.";
  const denied = "Could not verify this device. Try again or use your vault passphrase.";
  const retry = "The device request could not be confirmed. Start a new request.";

  if (bridge) {
    const signIn = el("sign-in-link");
    const signInLabel = signIn.textContent;
    signIn.onclick = async event => {
      event.preventDefault();
      // The native call ends before redemption. Keep the same button busy
      // until the signed-in page replaces this one or a retry is possible.
      if (calls.size || signIn.getAttribute("aria-disabled") === "true") return;
      signIn.setAttribute("aria-disabled", "true");
      signIn.textContent = "Signing in…";
      status("");
      let returned = false;
      try {
        const response = await native("login", {}, 300_000);
        returned = true;
        status("Finishing sign-in…");
        await api("/auth/android/redeem", { method: "POST", payload: response });
        location.replace("/");
      } catch (error) {
        signIn.textContent = signInLabel;
        signIn.removeAttribute("aria-disabled");
        if (error instanceof SignInFailure) status(error.message);
        // Earlier app builds did not distinguish cancellation from expiry.
        else if (!returned) status("Sign-in expired or was cancelled. Start sign-in again from this app.");
        else if (error?.statusCode === 401) status("Sign-in is no longer valid. Start sign-in again from this app.");
        else status("Could not finish sign-in. Check your connection and try again.");
      }
    };
    document.addEventListener("visibilitychange", () => {
      if (document.hidden && currentVault()) lock("Vault locked in the background.", { restoreFocus: false });
    });
  }

  function resetPairing() {
    clearTimeout(localExpiry);
    el("this-device-name").textContent = "";
    el("this-device-message").textContent = "";
    el("approve-this-device").reset();
    el("approve-this-device").hidden = true;
    if (currentKey() && enabled) el("device-settings").hidden = false;
    if (pending) post("cancel", { ticket: pending.ticket }).catch(() => {});
    pending = undefined;
    clearReview();
    candidate = undefined;
    el("pair-code").textContent = "";
    el("pair-status").textContent = "";
    el("pair-check").removeAttribute("aria-busy");
    for (const id of ["device-enroll", "find-pair"]) el(id).reset();
    for (const id of ["pairing", "device-request"]) el(id).hidden = true;
  }

  function reset(continuing) {
    version++;
    if (continuing) verification?.rechecking();
    else verification?.reset();
    stopChecks();
    unlocking = false;
    cancelRemoval();
    local = undefined;
    scope = undefined;
    permission();
    if (currentVault()) for (const cancel of calls.values()) cancel();
    resetPairing();
    el("device-settings").open = false;
    inventory.replaceChildren();
    clearFeedback();
    refreshTime.textContent = "";
    refreshTime.removeAttribute("datetime");
    el("device-refreshed").hidden = true;
    for (const id of ["device-unlock", "ask-device", "add-device", "device-options", "device-settings"]) el(id).hidden = true;
  }

  async function remove(active, id) {
    const challenge = await post("retire", { id });
    if (!active()) return;
    const signed = await signRemoval(currentVault(), currentKey(), challenge);
    if (!active()) return;
    await post("remove", signed);
    if (!active()) return;
    if (id === local?.id) {
      await native("forget", { scope, id }).catch(() => {});
      if (active()) signedOut();
    } else {
      await refresh(active);
    }
    status("Device removed. Rotate the vault data key separately if you suspect exposure.");
  }

  function deviceDate(list, name, value) {
    const caption = document.createElement("dt");
    const detail = document.createElement("dd");
    caption.textContent = name;
    detail.textContent = value ? new Date(value).toLocaleString() : "Never used";
    list.append(caption, detail);
  }

  function deviceCard({ id, label, enrolled, used }, index) {
    const card = document.createElement("li");
    const title = document.createElement("h2");
    title.id = "trusted-device-" + index;
    title.textContent = label;
    card.setAttribute("aria-labelledby", title.id);
    card.append(title);
    if (id === local?.id) {
      const current = document.createElement("span");
      current.textContent = "This device";
      card.append(current);
    }
    const details = document.createElement("dl");
    deviceDate(details, "Enrolled", enrolled);
    deviceDate(details, "Last used", used);
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = "Remove";
    button.setAttribute("aria-label", "Remove " + label);
    button.onclick = () => {
      removing = id;
      card.append(el("confirm-removal"));
      el("removal-label").textContent = "Remove “" + label + "” and end its sessions? Existing copies cannot be erased remotely.";
      el("confirm-removal").hidden = false;
      el("remove-cancel").focus();
    };
    card.append(details);
    if (!account || id !== local?.id) card.append(button);
    return card;
  }

  function clearFeedback() {
    clearTimeout(feedbackTimer);
    refreshButton.disabled = false;
    refreshButton.removeAttribute("aria-busy");
    refreshButton.textContent = "Refresh devices";
    refreshStatus.textContent = "";
  }

  function showDevices(devices, requestedAt) {
    cancelRemoval();
    inventory.replaceChildren(...devices.map(deviceCard));
    const now = new Date();
    refreshTime.dateTime = now.toISOString();
    refreshTime.textContent = now.toLocaleString();
    el("device-refreshed").hidden = false;
    const count = devices.length + (devices.length === 1 ? " trusted device" : " trusted devices");
    const summary = devices.length ? count : "No trusted devices";
    clearTimeout(feedbackTimer);
    if (requestedAt === undefined) {
      clearFeedback();
      refreshStatus.textContent = summary;
      return;
    }
    // Keep fast responses perceptible without delaying the list or other vault actions.
    feedbackTimer = setTimeout(() => {
      clearFeedback();
      refreshStatus.textContent = "Devices refreshed. " + count + ".";
      feedbackTimer = setTimeout(() => { refreshStatus.textContent = summary; }, 5000);
    }, Math.max(0, 400 - (performance.now() - requestedAt)));
  }

  function showRegistration(device) {
    if (!currentKey() && device.verifyOnly) verification?.show("registered", verifyLocked);
    else verification?.show(currentKey() ? "passphrase" : "ready");
  }

  async function refresh(active, requestedAt) {
    const started = ++version;
    if (!enabled || !navigator.onLine || !currentVault()?.key.rotation) {
      if (requestedAt !== undefined) throw new Error("Refresh unavailable");
      return;
    }
    const result = await post("list");
    if (!active() || started !== version) return;
    scope = result.scope;
    let unsupported = false;
    const found = bridge && await native("lookup", { scope }).catch(error => {
      unsupported = error instanceof UnsupportedHardware;
      return null;
    });
    if (!active() || started !== version) return;
    const grant = found?.id && result.devices.find(d => d.id === found.id);
    local = grant?.eligible && (!grant.linked || account?.verified()) ? { ...found, scope, linked: grant.linked } : undefined;
    el("device-unlock").hidden = !local;
    const fallback = unsupported ? hardwareHint : unavailable;
    el("device-help").textContent = unsupported ? hardwareHint : defaultHelp;
    const requestHint = found ? "You can request approval from another unlocked device on this account." : fallback;
    el("device-hint").textContent = local ? "Or use your vault passphrase." : requestHint;
    el("ask-device").hidden = el("add-device").hidden = !found || Boolean(local);
    if (account && !account.verified()) {
      el("ask-device").hidden = el("add-device").hidden = true;
      if (!local && !unsupported) el("device-hint").textContent = "Verify this phone above or use your vault passphrase.";
    } else if (account && found && !local && grant?.linked) {
      el("ask-device").hidden = el("add-device").hidden = true;
      el("device-hint").textContent = "Verify the account device that was approved for Personal or use your passphrase.";
    } else if (account && found && !local) {
      el("device-hint").textContent = "To enable device unlock, open Personal and select Trusted devices for Personal.";
    }
    el("device-settings").hidden = !currentKey();
    if (account) {
      const canChange = !el("add-device").hidden || Boolean(local);
      el("add-device").hidden = true;
      permission(canChange);
    }
    if (currentKey()) showDevices(result.devices, requestedAt);
    if (bridge && watching === undefined && !unlocking && !pending) {
      if (unsupported) verification?.show("hardware");
      else if (!found) reportFailure("failed");
      else if (!local) verification?.show("unenrolled");
      else showRegistration(local);
    }
    return local;
  }

  function configure(allowed, failure, keepVerification = false) {
    // Only a manual or idle lock may carry a checked device into the locked view.
    // Retire the old monitor and its responses before starting a new check.
    const resume = keepVerification && allowed && !failure && navigator.onLine &&
      !document.hidden && currentVault()?.key.rotation && checkedDevice;
    reset(resume);
    enabled = allowed;
    account?.configure(allowed, keepVerification && !document.hidden && navigator.onLine, failure);
    if (!enabled || !currentVault()?.key.rotation) return;
    el("device-options").hidden = false;
    el("device-hint").textContent = unavailable;
    if (resume) {
      local = resume;
      scope = resume.scope;
      void monitorDevice(() => !currentKey(), resume, "check", true);
      return;
    }
    // A successful inventory read cannot undo a failed access check.
    // Keep the reason visible until the user retries or connectivity returns.
    if (failure) reportFailure(failure);
    else verifyRegistration();
  }

  function verificationFailure(error) {
    if (error instanceof UnsupportedHardware) return "hardware";
    if (!navigator.onLine || error?.name === "TimeoutError" || error instanceof TypeError ||
        error?.statusCode >= 500) return "network";
    if (error?.statusCode === 403) return "denied";
    return "failed";
  }

  function reportFailure(reason) {
    if (!currentKey() && (reason === "denied" || reason === "network")) {
      // A late inventory response must not revive an obsolete unlock action.
      version++;
      local = undefined;
      el("device-unlock").hidden = true;
      el("device-hint").textContent = reason === "network"
        ? "Reconnect to verify this device. Your vault will stay locked until you unlock it."
        : "Check this device again or unlock with your vault passphrase.";
    }
    verification?.show(reason, verifyRegistration);
  }

  // These inventory reads run outside the UI action handler. A policy
  // denial must still close Personal and retire its offline copy.
  function refreshInBackground(active, onFailure) {
    const expected = version + 1;
    void refresh(active).catch(error => {
      if (!active() || version !== expected) return;
      if (error?.statusCode === 401) return signedOut();
      if (error?.statusCode === 423) return travelDenied(error);
      onFailure(error);
    });
  }

  function verifyRegistration(event) {
    if (!enabled || unlocking || watching !== undefined) return;
    if (bridge) {
      if (!navigator.onLine) {
        reportFailure("network");
        if (event) verification?.openHelp();
        return;
      }
      if (event && !currentKey()) status("");
      verification?.show("checking");
    }
    refreshInBackground(() => true, error => {
      if (bridge) reportFailure(verificationFailure(error));
    });
  }

  // This path deliberately has no peer, shared secret, vault envelope or unlock callback.
  const verifyLocked = run(async active => {
    const device = local;
    if (!device?.verifyOnly || currentKey() || !enabled || pending || unlocking) return;
    if (!navigator.onLine) return reportFailure("network");
    stopChecks();
    const current = () => active() && local === device && !currentKey() && navigator.onLine;
    unlocking = true;
    verification?.show("checking");
    try {
      const challenge = await post("verify", { id: device.id });
      if (!current()) return;
      const { proof } = await native("verifyOnly", {
        id: device.id, scope: device.scope, nonce: challenge.nonce,
      });
      if (!current()) return;
      const result = await post("confirm", { ticket: challenge.ticket, proof });
      if (!current()) return;
      if (result.scope !== device.scope) throw new Error("Verification scope changed");
      await monitorDevice(active, device, "observe");
    } catch (error) {
      if (active()) {
        const reason = verificationFailure(error);
        if (reason === "failed" && local === device) verification?.show(reason, verifyLocked);
        else reportFailure(reason);
      }
      throw error;
    } finally {
      if (active()) unlocking = false;
    }
  }, denied);

  async function unlock(active) {
    const device = local;
    const challenge = await post("unlock", { id: device.id });
    if (!active()) return;
    const { proof, shared } = await native("verify", { id: device.id, scope: device.scope,
      nonce: challenge.nonce, peer: challenge.peer });
    if (!active()) return;
    const record = await post("finish", { ticket: challenge.ticket, proof });
    if (!active() || record.wrap.ephemeral !== challenge.peer) return;
    const opened = await openDevice(currentVault(), device, shared, record);
    try {
      if (active() && (await post("check", { id: device.id })).scope === device.scope && active()) return opened;
    } catch (error) {
      opened.raw.fill(0);
      throw error;
    }
    opened.raw.fill(0);
  }

  el("device-unlock").onclick = run(async active => {
    const device = local;
    if (!navigator.onLine || !device) return status(unavailable);
    stopChecks();
    // Invalidate the entire attempt on disconnect, including the final access
    // check while the view is being prepared and periodic checks haven't started.
    unlocking = true;
    verification?.show("checking");
    try {
      const result = await unlock(active);
      if (!result) {
        if (active()) reportFailure("failed");
        return;
      }
      result.raw.fill(0);
      if (active() && local === device && navigator.onLine) await unlocked(active, result.key, device);
    } catch (error) {
      if (active()) reportFailure(verificationFailure(error));
      throw error;
    } finally {
      if (active()) unlocking = false;
    }
  }, denied);

  function request() {
    if (account ? (currentKey() || el("ask-device").hidden || !account.device()) : el("add-device").hidden) return;
    resetPairing();
    verification?.reset();
    el("device-settings").hidden = true;
    el("device-request").hidden = false;
    el("device-enroll").hidden = false;
    if (account) {
      el("device-label").value = account.device().label;
      el("device-enroll").querySelector("button").focus();
    } else el("device-label").focus();
  }
  el("add-device").onclick = request;
  el("ask-device").onclick = request;
  el("pair-cancel").onclick = () => {
    resetPairing();
    lock("Device request cancelled.");
  };
  const failedRefresh = "Could not refresh devices. Check your connection and try again.";
  refreshButton.onclick = run(async active => {
    clearFeedback();
    cancelRemoval();
    refreshButton.disabled = true;
    refreshButton.setAttribute("aria-busy", "true");
    refreshButton.textContent = "Refreshing…";
    refreshStatus.textContent = "Checking trusted devices…";
    try {
      await refresh(active, performance.now());
    } catch (error) {
      if (active()) {
        clearFeedback();
        refreshStatus.textContent = failedRefresh;
      }
      throw error;
    }
  }, failedRefresh);

  function showLocalApproval(pair) {
    el("this-device-name").textContent = "Allow “" + pair.label + "” to unlock this vault after you confirm on the phone?";
    el("approve-this-device").hidden = false;
    el("this-device-name").focus();
    localExpiry = setTimeout(() => {
      if (pending !== pair) return;
      resetPairing();
      status("Device approval expired. Choose Trust this device to start again.");
      el("add-device").focus();
    }, Math.max(0, pair.expires - Date.now()));
  }

  const reviewCode = el("pair-input");
  const reviewForm = el("approve-pair");
  const expiredReview = "This request expired. Ask the other device for a new code.";
  const endedReview = "This request is no longer available. Check Trusted devices or request a new code.";
  let reviewVersion = 0;
  let reviewExpiry;

  // Consent and any passphrase belong to one reviewed request. Editing the
  // code also retires an inspection that has not finished rendering yet.
  function clearReview(message = "") {
    reviewVersion++;
    clearTimeout(reviewExpiry);
    approval = undefined;
    reviewForm.reset();
    reviewForm.hidden = true;
    el("approve-name").textContent = "";
    el("review-status").textContent = message;
  }
  reviewCode.oninput = () => clearReview();

  function endReview(message) {
    const refocus = reviewForm.contains(document.activeElement);
    clearReview(message);
    reviewCode.value = "";
    if (refocus) reviewCode.focus();
  }

  async function review(active) {
    if (pending || !el("device-request").hidden) return;
    clearReview();
    const started = reviewVersion;
    const entered = reviewCode.value.trim();
    const current = () => active() && started === reviewVersion && reviewCode.value.trim() === entered;
    let pair;
    try {
      ({ pair } = await post("inspect", { code: entered }));
    } catch (error) {
      if (error?.statusCode !== 403) throw error;
      if (current()) endReview(endedReview);
      return;
    }
    const code = await pairingCode(pair);
    if (!current()) return;
    if (code !== entered || pair.scope !== scope || !currentKey()) throw new Error("Request changed");
    if (pair.expires <= Date.now()) return endReview(expiredReview);
    approval = pair;
    reviewExpiry = setTimeout(() => {
      if (approval === pair) endReview(expiredReview);
    }, pair.expires - Date.now());
    el("approval-passphrase").hidden = Boolean(local);
    el("approve-name").textContent = "Trust “" + pair.label + "” with access to this vault? Verify code " + code + ".";
    reviewForm.hidden = false;
    el(local ? "approve-check" : "approval-secret").focus();
  }

  toggle.onclick = run(async active => {
    const phone = account?.device();
    const key = currentKey();
    if (toggle.disabled || !phone || !key || !scope || pending || !navigator.onLine) return;
    const current = () => active() && currentKey() === key && account.device()?.id === phone.id && navigator.onLine;
    toggle.disabled = true;
    toggle.setAttribute("aria-busy", "true");
    note.textContent = local ? "Removing Personal access…" : "Confirm on your phone…";
    try {
      if (local) await remove(current, local.id);
      else await enroll(current, phone.label, true);
    } catch (error) {
      if (current()) {
        resetPairing();
        note.textContent = "Could not confirm the change. Refresh devices and try again.";
      }
      throw error;
    } finally {
      toggle.removeAttribute("aria-busy");
      if (current() && !pending && toggle.disabled) refreshInBackground(current, () => permission());
    }
  }, "Could not confirm Personal access. Refresh devices and try again.");

  el("device-enroll").onsubmit = run(async active => {
    const label = account ? account.device()?.label : el("device-label").value.trim();
    if (!label || !scope || local || el("device-request").hidden) return;
    if (account && (currentKey() || el("ask-device").hidden)) return;
    await enroll(active, label, false);
  }, retry);

  async function enroll(active, label, samePhone) {
    const device = await native("create", { scope });
    if (!active()) return;
    const { id, signing, agreement } = device;
    const { pair, peer, nonce } = await post(account ? "authorize" : "enroll", { id, label, signing, agreement });
    if (!active() || pair.scope !== scope || pair.label !== label || pair.id !== id ||
        pair.signing !== signing || pair.agreement !== agreement) return;
    const { proof, shared } = await native("verify", { scope, id, peer, nonce });
    const confirmation = await confirmAgreement(shared, nonce);
    if (!active()) return;
    const receipt = await post("prove", { ticket: pair.ticket, proof, confirmation });
    if (!active() || !matchesProof(pair, receipt.pair)) {
      post("cancel", { ticket: pair.ticket }).catch(() => {});
      if (active()) throw new Error("Device request changed");
      return;
    }
    pending = pair;
    candidate = device;
    el("device-enroll").hidden = true;
    if (samePhone) {
      const valid = () => active() && pending === pair && candidate === device && pair.scope === scope &&
        account.device()?.label === label && pair.expires > Date.now();
      if (!valid()) throw new Error("Personal request expired");
      return grant(active, valid, pair, currentVault());
    }
    if (currentKey()) return showLocalApproval(pair);

    const code = await pairingCode(pair);
    if (!active() || pending !== pair) return;
    el("pair-code").textContent = code;
    el("pair-guide").textContent =
      "On an unlocked device using the same sign-in provider, enter this code in Trusted devices within three minutes.";
    el("pairing").hidden = false;
  }

  // On short screens the global status is several screens above the request.
  function pairingNotice(message) {
    const notice = el("pair-status");
    notice.textContent = message;
    notice.scrollIntoView({ block: "nearest" });
  }

  el("pair-check").onclick = run(async active => {
    const pair = pending;
    if (!pair) return;
    const current = () => active() && pending === pair;
    el("pair-check").setAttribute("aria-busy", "true");
    pairingNotice("Checking approval…");
    let result;
    try {
      result = await refresh(current);
    } catch (error) {
      if (!current()) return;
      if (error?.statusCode === 401 || error?.statusCode === 423) throw error;
      pairingNotice(verificationFailure(error) === "network"
        ? "Could not check approval. Check your connection and try again."
        : retry);
      return;
    } finally {
      if (pending === pair) el("pair-check").removeAttribute("aria-busy");
    }
    if (!current()) return;
    if (!result || result.id !== candidate?.id) {
      pairingNotice(pair.expires <= Date.now()
        ? "This request expired. Cancel it and start a new request."
        : "No approval found yet. Approve this phone on your other device, then check again.");
      return;
    }
    pending = undefined;
    resetPairing();
    showRegistration(result);
    status("Device approved. Personal is still locked.");
    if (result.verifyOnly && !account) {
      el("verification-action").focus({ preventScroll: true });
      el("verification").scrollIntoView({ block: "nearest" });
    } else {
      el("device-unlock").focus();
    }
  }, retry);
  el("find-pair").onsubmit = run(review, retry);
  // Local consent is only for the exact request this unlocked app just proved.
  // Requests looked up by code always need the separate comparison and checkbox.
  el("approve-this-device").onsubmit = run(async active => {
    const pair = pending;
    if (!pair || !currentKey() || local || pair.id !== candidate?.id || pair.scope !== scope ||
        el("approve-this-device").hidden || pair.expires <= Date.now()) return;
    const input = el("this-device-passphrase");
    const passphrase = input.value;
    input.value = "";
    el("this-device-message").textContent = "";
    const vault = currentVault();
    const valid = () => active() && pending === pair && pair.expires > Date.now();
    let raw;
    try {
      raw = await openVaultMaterial(vault.id, vault.key, passphrase);
    } catch {
      if (valid()) {
        el("this-device-message").textContent = "Check your vault passphrase and try again.";
        input.focus();
      }
      return;
    }
    await grant(active, valid, pair, vault, raw);
  }, "Could not approve this device. Start a new request.");

  reviewForm.onsubmit = run(async active => {
    const pair = approval;
    if (!pair || pending || !el("approve-check").checked) return;
    const valid = () => {
      if (!active() || approval !== pair) return false;
      if (pair.expires > Date.now()) return true;
      endReview(expiredReview);
      return false;
    };
    if (!valid()) return;
    const passphrase = el("approval-secret").value;
    reviewForm.reset();
    const vault = currentVault();
    const raw = local ? (await unlock(active))?.raw : await openVaultMaterial(vault.id, vault.key, passphrase);
    if (raw) await grant(active, valid, pair, vault, raw);
  }, "Could not approve this device. Check your verification and request a fresh code.");

  async function grant(active, valid, pair, vault, raw) {
    let signed;
    try {
      if (!valid()) return;
      signed = raw ? await approveDevice(vault, currentKey(), raw, pair)
        : await signPersonalApproval(vault, currentKey(), pair);
    } finally { raw?.fill(0); }
    if (!valid()) {
      if (pending === pair) resetPairing();
      return;
    }

    // The deadline limits submission. Only the service can tell whether a
    // submitted approval succeeded. Never expire it while waiting for a reply.
    const here = pending === pair;
    const current = () => active() && (here ? pending : approval) === pair;
    clearTimeout(here ? localExpiry : reviewExpiry);
    try {
      await post("approve", signed);
    } catch (error) {
      return approvalFailure(error, current, here);
    }
    if (!current()) return;
    pending = undefined;
    resetPairing();
    await refreshAfterApproval(active);
  }

  function approvalFailure(error, current, here) {
    if (error?.statusCode === 401 || error?.statusCode === 423) throw error;
    if (!current()) return;
    if (!here && error?.statusCode === 403) return endReview(endedReview);
    resetPairing();
    if (error?.statusCode < 500) throw error;
    clearFeedback();
    status("Could not confirm approval. Choose Refresh devices before starting another request.");
  }

  async function refreshAfterApproval(active) {
    try {
      await refresh(active);
    } catch (error) {
      if (error?.statusCode === 401 || error?.statusCode === 423) throw error;
      if (!active()) return;
      clearFeedback();
      status("Device approved. Choose Refresh devices to update the list.");
      return;
    }
    if (active()) status("Device approved. Local verification is required each time you unlock.");
  }

  window.addEventListener("offline", () => {
    if (unlocking || watching !== undefined) {
      lock("Connection lost. Device unlock requires an online check.");
    } else if (enabled && bridge && !currentKey()) {
      configure(true);
    } else if (enabled && bridge && !pending) {
      version++;
      clearFeedback();
      reportFailure("network");
    }
  });

  window.addEventListener("online", () => {
    if (!enabled || !bridge) return;
    if (!currentKey()) configure(true);
    else if (!pending) verifyRegistration();
  });

  async function monitorDevice(active, device, action, resuming = false) {
    stopChecks();
    const started = monitor;
    const current = () => active() && started === monitor;
    const check = async () => {
      const result = await post(action, { id: device.id });
      if (result.scope !== device.scope) throw new Error("Device no longer trusted");
    };
    const schedule = () => {
      // Only retain public lookup metadata. Every unlock still needs a new challenge.
      if (action === "check") {
        const { id, scope, verifyOnly, signing, agreement } = device;
        checkedDevice = { id, scope, verifyOnly, signing, agreement };
      }
      if (resuming) {
        el("device-unlock").hidden = false;
        el("device-hint").textContent = "Or use your vault passphrase.";
      }
      watching = setTimeout(recheck, accessCheckMs);
      verification?.verified(recheck, accessCheckMs);
    };
    async function recheck() {
      if (!current()) return;
      clearTimeout(watching);
      verification?.rechecking();
      try {
        await check();
        if (current()) schedule();
      } catch (error) {
        if (!current()) return;
        if (error?.statusCode === 401) return signedOut();
        if (error?.statusCode === 423) return travelDenied(error);
        const deviceFailure = verificationFailure(error);
        const message = deviceFailure === "network" ? "Connection lost. Device unlock requires an online check."
          : "Device access ended. Unlock again.";
        lock(message, { deviceFailure });
      }
    }
    // A lock has already cleared the vault. Handle denial like a scheduled
    // recheck, without waiting for or reusing any earlier unlock operation.
    if (resuming) return recheck();
    await check();
    if (current()) schedule();
  }

  async function opened(active, device) {
    resetPairing();
    stopChecks();
    if (!enabled || !currentVault()?.key.rotation) return;
    el("device-settings").hidden = false;
    if (device) {
      await monitorDevice(active, device, "check");
      if (!active()) return;
    } else if (bridge) {
      verification?.show("passphrase");
    }
    refreshInBackground(active, error => {
      if (bridge && !device && watching === undefined) {
        verification?.show(verificationFailure(error), verifyRegistration);
      }
    });
  }
  function requireKitAccess(active, vault, device) {
    if (!active() || !enabled || !currentKey() || !navigator.onLine || !account?.verified() ||
        !local?.linked || local.id !== device?.id || local.scope !== device.scope ||
        currentVault()?.id !== vault.id || currentVault().key.rotation.generation !== vault.key.rotation.generation) {
      throw new Error("Phone access changed");
    }
  }

  async function preparePhoneKit(active, vault) {
    const device = local;
    const check = () => requireKitAccess(active, vault, device);
    check();
    const challenge = await post("kit_begin", { id: device.id });
    check();
    const { proof, shared } = await native("verify", { id: device.id, scope: device.scope,
      nonce: challenge.nonce, peer: challenge.peer });
    check();
    const scope = challenge.nextScope;
    const { id, signing, agreement } = await native("create", { scope });
    check();
    // Delivery and local preparation consume the same window as confirmation.
    const requestedAt = Date.now();
    const entry = await post("kit_open", { ticket: challenge.ticket, proof, id, signing, agreement });
    check();
    const { renewal, nonce } = entry;
    if (entry.wrap.ephemeral !== challenge.peer || renewal.scope !== scope || renewal.id !== id ||
        renewal.signing !== signing || renewal.agreement !== agreement || renewal.label !== entry.pair.label) {
      throw new Error("Unexpected phone renewal");
    }
    const { key, raw } = await openDevice(vault, device, shared, entry);
    try {
      check();
      const approval = await approveDevice(vault, key, raw, renewal);
      const prepared = await prepareKitFromMaterial(vault.id, vault.key, raw, renewal.ticket);
      check();
      prepared.request.phone = { previous: device.id, scope: device.scope, renewal, nonce, approval };
      return { ...prepared, requestedAt };
    } finally { raw.fill(0); }
  }

  async function confirmPhoneKit(active, vault, { previous, scope, renewal, nonce, approval }) {
    const check = () => requireKitAccess(active, vault, { id: previous, scope });
    check();
    const next = await native("lookup", { scope: renewal.scope });
    check();
    if (next.id !== renewal.id) throw new Error("Renewal key unavailable");
    const { proof, shared } = await native("verify", { id: next.id, scope: renewal.scope,
      nonce, peer: approval.ephemeral });
    check();
    // Trial-open the exact envelope with the new hardware key before the
    // transaction can retire this phone's current way back into Personal.
    const opened = await openDevice(vault, { ...next, scope: renewal.scope }, shared,
      { pair: renewal, wrap: approval, signature: approval.signature });
    opened.raw.fill(0);
    check();
    return { ...approval, proof };
  }

  return { configure, opened, refreshAccount: account?.refreshInventory, preparePhoneKit, confirmPhoneKit };
}
