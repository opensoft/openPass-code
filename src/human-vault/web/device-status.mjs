const byId = id => document.getElementById(id);
const reconnect = [
  "Check Wi-Fi or mobile data and turn off airplane mode.",
  "If the network needs a sign-in, complete it and return to openPass.",
  "Once connected, tap Verify device if needed. Follow the prompts to unlock.",
];
const help = {
  unregistered: ["Device not registered", "Register this phone for your openPass account before opening a vault.",
    ["Choose Register device and confirm on this phone.", "To allow device unlock, approve each vault separately."]],
  otherRegistration: ["This copy of openPass isn’t registered",
    "Your account has a registered device, but this copy of openPass doesn’t match it.",
    ["If you have two openPass icons, open the original app in the Android profile you registered.",
      "Only choose Register device here if you want to register this copy separately."]],
  network: ["Can’t reach openPass", "openPass could not contact the server to verify this device. This does not mean the device was removed.", reconnect],
  registered: ["Device registered", "Verify this phone while Personal stays locked. Compatibility mode requires a strong biometric.",
    ["Verify device checks your registration with openPass. It cannot open your vault.",
      "To see your items, choose the lock icon and authenticate separately."]],
  ready: ["Confirm on this device", "This device is registered. Unlock requires a fresh online check and confirmation on your phone.",
    ["Choose Unlock with this device.", "Follow the phone prompts. Compatibility mode needs two biometric confirmations. You can also use your vault passphrase."]],
  unenrolled: ["Device not registered", "This device has no matching approval for this vault.",
    ["Check that you signed in to the correct account.", "Unlock with your passphrase and choose Trusted devices, then Trust this device."]],
  hardware: ["Device unlock unavailable", "This device lacks the secure hardware required for trusted unlock.",
    ["Use your vault passphrase.", "Use a supported device to set up trusted unlock."]],
  failed: ["Verification incomplete", "The request was cancelled, timed out or could not be confirmed. Your vault access has not changed.",
    ["Check your connection and try again.", "If this keeps happening, use your vault passphrase and check Trusted devices."]],
  denied: ["Device access unavailable", "openPass could not confirm access for this device.",
    ["Tap Verify device to check whether this phone is still registered.", "Use your passphrase and review Trusted devices before making a new request."]],
  passphrase: ["Passphrase access", "You opened the vault using your passphrase. This session did not verify your device.",
    ["To use a registered device, lock the vault and choose Unlock with this device."]],
  verified: ["Device verified", "Your phone confirmed your identity and openPass confirmed access for this vault.",
    ["Reverify checks access with the server now. A locked vault still needs a separate unlock.",
      "The vault locks after five minutes without activity. Leaving the Android app locks it immediately."]],
  checking: ["Checking device", "openPass is checking whether this device can access the vault.", []],
};

// An informational local result only. It has no role in enrollment, proof or unlock.
function displayQualification() {
  const checker = globalThis.openPassKeyCheck;
  if (!checker) return;
  const panel = byId("qualification");
  const link = byId("qualify-device");
  panel.hidden = false;
  byId("qualification-state").setAttribute("role", "status");
  byId("phone-security").hidden = false;
  let highlighted = false;
  checker.onmessage = ({ data }) => {
    if (data === "highlight" && panel.dataset.qualified === "true" && !highlighted) {
      highlighted = true;
      // Keep the text steady and readable. Only the background of the qualification row pulses.
      if (!matchMedia("(prefers-reduced-motion: reduce)").matches) {
        panel.animate([
          { backgroundColor: "#e4f6ed" }, { backgroundColor: "#8dddb3" }, { backgroundColor: "#e4f6ed" },
        ], { duration: 900, iterations: 5, easing: "ease-in-out" });
      }
      return;
    }
    if (data !== "qualified" && data !== "incomplete") return;
    const passed = data === "qualified";
    panel.dataset.qualified = String(passed);
    byId("qualification-state").textContent = passed ? "Device qualified" : "Checks incomplete";
    link.textContent = passed ? "Check again" : "Qualify device";
  };
  checker.postMessage("status");
}

export function deviceStatus() {
  displayQualification();
  const account = Boolean(globalThis.openPassAccount);
  const bar = byId("verification");
  const label = byId("verification-state");
  const detail = byId("verification-detail");
  const action = byId("verification-action");
  const dialog = byId("verification-dialog");
  let timer;
  let state;

  function explain() {
    let [title, description, steps] = help[state];
    if (account && state === "verified") {
      description = "This phone is verified for your openPass account. Each vault needs separate authorization.";
      steps = ["Reverify checks your account registration. It never opens a vault.",
        "Open Personal, choose Trusted devices for Personal and turn on Allow this phone to unlock Personal."];
    } else if (account && state === "failed") {
      description = "The phone could not confirm your account registration. This did not unlock a vault.";
      steps = ["If you have two openPass icons, use the original app in the Android profile you registered.",
        "Tap Check registration to refresh this phone’s status. You can still use your vault passphrase."];
    } else if (account && state === "network") {
      steps = [...reconnect.slice(0, 2),
        "Once online, choose Check registration if shown, then Verify device. Verification cannot unlock Personal."];
    } else if (account && state === "denied") {
      steps = ["Choose Check registration to refresh the list of account devices.", "You can still use your vault passphrase."];
    } else if (account && state === "checking") {
      description = "Checking this phone for your openPass account.";
    }
    byId("verification-title").textContent = title;
    byId("verification-explanation").textContent = description;
    byId("verification-tips").replaceChildren(...steps.map(step => {
      const li = document.createElement("li");
      li.textContent = step;
      return li;
    }));
  }
  function openHelp() {
    explain();
    dialog.showModal();
  }
  byId("verification-help").onclick = openHelp;
  byId("verification-close").onclick = () => dialog.close();

  function reset() {
    clearInterval(timer);
    action.onclick = null;
    bar.hidden = true;
    dialog.close();
    state = undefined;
  }

  function show(next, retry) {
    clearInterval(timer);
    const verified = next === "verified";
    const checking = next === "checking";
    state = next;
    bar.dataset.tone = verified ? "good" : checking ? "waiting" : "bad";
    const text = verified ? "Device verified" : checking ? "Checking device…" : "Not verified";
    if (text !== label.textContent) label.textContent = text;
    detail.textContent = checking || verified ? "" : help[next][0];
    action.removeAttribute("aria-disabled");
    action.hidden = !retry;
    if (verified) action.textContent = "Reverify";
    else if (next === "unregistered" || next === "otherRegistration") action.textContent = "Register device";
    else if (account && ["failed", "network", "denied"].includes(next)) action.textContent = "Check registration";
    else action.textContent = "Verify device";
    action.onclick = retry ?? null;
    bar.hidden = false;
    if (dialog.open) explain();
  }

  function verified(recheck, interval) {
    show("verified", recheck);
    // Display the next authorization check, never a lifetime for the enrollment.
    const next = performance.now() + interval;
    const tick = () => {
      const remaining = Math.ceil((next - performance.now()) / 1000);
      detail.textContent = remaining > 0 ? "Next server check in " + remaining + "s" : "Checking access…";
    };
    tick();
    timer = setInterval(tick, 1000);
  }

  function rechecking() {
    // Keep focus and the announced state stable during routine access checks.
    clearInterval(timer);
    action.onclick = null;
    action.setAttribute("aria-disabled", "true");
    detail.textContent = "Checking access…";
  }

  return { reset, show, verified, rechecking, openHelp };
}
