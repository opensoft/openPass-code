import { openWalletPasskey, sealWalletPasskey } from "./crypto.mjs";
import { parseWalletReference, walletPreviewVersion, walletSite } from "./wallet-reference.mjs";

const lookupMessages = {
  available: "Passkey in openWallet",
  "no-match": "No matching passkey in openWallet",
  "selection-required": "Check in openWallet",
  "reference-unavailable": "Linked passkey unavailable",
  locked: "Unlock openWallet to check",
};

function savedMetadata(value) {
  const reference = parseWalletReference(value);
  if (reference) return { reference, legacy: true, origin: reference.origin };
  if (value?.reference && Object.keys(value).length === 2 && Number.isSafeInteger(value.itemVersion)) {
    const linked = parseWalletReference(value.reference);
    if (linked) return { reference: linked, origin: linked.origin, itemVersion: value.itemVersion };
  }
  if (value && Object.keys(value).length === 3 && Number.isSafeInteger(value.itemVersion) && typeof value.binding === "string"
      && /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(value.binding)
      && typeof value.origin === "string" && walletSite(value.origin) === value.origin) return value;
  return null;
}

export function createWalletPasskeyControls({ api, run, current, vaultId, itemKey }) {
  const details = document.querySelector("#wallet-passkey");
  const indicator = document.querySelector("#wallet-passkey-indicator");
  const announcement = document.querySelector("#wallet-passkey-announcement");
  const status = document.querySelector("#wallet-passkey-status");
  const form = document.querySelector("#wallet-passkey-form");
  const input = document.querySelector("#wallet-passkey-reference");
  const use = document.querySelector("#wallet-passkey-use");
  const unlink = document.querySelector("#wallet-passkey-unlink");
  const refresh = document.querySelector("#wallet-passkey-refresh");
  const confirm = document.querySelector("#wallet-passkey-confirm");
  const linkButton = document.querySelector("#wallet-passkey-link");
  let state, expiry;
  let generation = 0;

  function showAvailability(message) {
    indicator.textContent = message;
    announcement.textContent = message;
  }

  function reset() {
    generation++;
    clearTimeout(expiry);
    state = undefined;
    details.hidden = true;
    details.open = false;
    status.textContent = "";
    showAvailability("");
    form.reset();
    form.hidden = true;
    use.hidden = true;
    unlink.hidden = true;
    confirm.hidden = true;
    linkButton.hidden = true;
  }

  function valid(entry, request = generation) {
    return generation === request && current() === entry && !details.hidden;
  }

  function show(entry) {
    const origin = walletSite(entry.summary?.website);
    if (entry.archived || entry.summary?.type !== "login") return;
    details.hidden = false;
    if (!origin) return;
    void load(() => true, entry);
  }

  function path(entry) {
    return "/v1/vault/" + vaultId() + "/items/" + entry.id + "/wallet-passkey";
  }

  function payload(link) {
    return { itemVersion: link.itemVersion, revision: link.revision };
  }

  function display(link, lookupStatus) {
    const { reference, legacy, sealed, available, lookup, origin } = link;
    const linked = Boolean(reference);
    const supportedLink = linked && reference.origin === origin;
    const savedForOtherOrigin = sealed && !link.matchesItem;
    form.hidden = !available || !origin || (lookup && !legacy);
    unlink.hidden = !sealed;
    unlink.textContent = link.binding && !linked ? "Clear wallet match" : "Unlink passkey";
    use.hidden = !supportedLink || !link.matchesItem || !(legacy ? available : lookup && lookupStatus === "available");
    confirm.hidden = !lookup || lookupStatus !== "selection-required" || Boolean(sealed);
    linkButton.hidden = !lookup || !link.binding || lookupStatus !== "available";
    let message;

    if (savedForOtherOrigin) {
      status.textContent = link.changedRevision ? "The login changed. Clear its wallet match and check again."
        : "This link is unavailable for the saved website. You can remove it.";
      message = linked ? "Linked passkey unavailable" : "";
    } else if (!lookup || lookupStatus === "unavailable") {
      message = linked ? "Passkey linked · OpenWallet unavailable" : "OpenWallet unavailable";
      if (!available) {
        status.textContent = linked ? "Passkey linked. OpenWallet handoff is unavailable." : "OpenWallet handoff is unavailable.";
      } else if (!origin) {
        status.textContent = "A saved HTTPS website is required for linking.";
      } else {
        status.textContent = linked ? "Passkey linked for " + origin + "." : "Link an approved reference for " + origin + ".";
      }
      if (legacy && available) message = "Passkey linked";
    } else {
      message = lookupMessages[lookupStatus] ?? "Checking openWallet…";
      status.textContent = "";
    }
    showAvailability(origin && (lookup || sealed) ? message : "");
  }

  async function lookupRequest(link, operation, values = {}) {
    const interactive = operation === "confirm" || operation === "link";
    return api(path(link.entry) + "/lookup", { method: "POST",
      ...(interactive && { timeoutMs: 95_000 }),
      payload: { operation, origin: link.origin, ...payload(link), ...values },
    });
  }

  async function load(active, entry) {
    const request = ++generation;
    clearTimeout(expiry);
    state = undefined;
    showAvailability("");
    status.textContent = "";
    use.hidden = true;
    confirm.hidden = true;
    linkButton.hidden = true;
    try {
      const saved = await api(path(entry));
      if (!active() || !valid(entry, request)) return;
      if (saved.itemVersion !== entry.version) {
        status.textContent = "The item changed. Reopen it to refresh the link.";
        return;
      }
      let metadata;
      if (saved.sealed) {
        try { metadata = savedMetadata(await openWalletPasskey(itemKey(), vaultId(), entry.id, saved.sealed)); }
        catch { /* Ordinary vault fields remain usable when wallet metadata cannot be opened. */ }
      }
      if (!active() || !valid(entry, request)) return;
      const origin = walletSite(entry.summary.website);
      const changedRevision = metadata && !metadata.legacy && metadata.itemVersion !== entry.version;
      const matchesItem = metadata?.origin === origin && !changedRevision;
      const link = { ...saved, entry, origin, matchesItem, changedRevision, reference: metadata?.reference,
        binding: metadata?.binding, legacy: metadata?.legacy };
      state = link;
      const eligible = saved.lookup && origin && (!saved.sealed || matchesItem) && !link.legacy;
      display(link, eligible ? undefined : "unavailable");
      if (!eligible) return;
      const started = performance.now();
      const res = await lookupRequest(link, "lookup", {
        ...(link.binding && { binding: link.binding }), ...(link.reference && { reference: link.reference }),
      });
      if (!active() || !valid(entry, request)) return;
      const duration = res.expiresInMs - (performance.now() - started);
      if (["available", "no-match", "reference-unavailable"].includes(res.status) &&
          (!Number.isSafeInteger(res.expiresInMs) || res.expiresInMs > 60_000 || duration <= 0)) return display(link, "unavailable");
      display(link, res.status);
      if (duration > 0) expiry = setTimeout(() => {
        if (valid(entry, request)) display(link, "unavailable");
      }, duration);
    } catch {
      if (!active() || !valid(entry, request)) return;
      if (state) display(state, "unavailable");
      else {
        showAvailability("OpenWallet unavailable");
        status.textContent = "Unable to read the wallet passkey link.";
      }
    }
  }

  function refreshLink() {
    const entry = current();
    if (entry && !details.hidden) void load(() => true, entry);
  }

  details.addEventListener("toggle", () => {
    if (details.open && !state) void refreshLink();
  });
  refresh.addEventListener("click", refreshLink);
  for (const event of ["online", "offline"]) window.addEventListener(event, () => {
    const entry = current();
    if (!entry || details.hidden) return;
    if (navigator.onLine) void load(() => true, entry);
    else {
      generation++;
      clearTimeout(expiry);
      if (state) display({ ...state, available: false, lookup: false }, "unavailable");
    }
  });

  function walletAction(operation, expected, button) {
    return async () => {
      const link = state;
      if (!link?.lookup || !valid(link.entry) || button.disabled) return;
      const request = generation;
      const active = () => valid(link.entry, request);
      if (document.activeElement === button) refresh.focus();
      button.disabled = true;
      status.textContent = "";
      try {
        const result = await lookupRequest(link, operation, operation === "link" ? { binding: link.binding } : {});
        if (!active()) return;
        if (result.status !== expected) {
          display(link, result.status);
          return;
        }
        const reference = result.reference && parseWalletReference({ provider: "openWallet", version: walletPreviewVersion,
          credentialRef: result.reference, origin: link.origin });
        const metadata = operation === "confirm" ? savedMetadata({ binding: result.binding, origin: link.origin, itemVersion: link.itemVersion })
          : reference && { reference, itemVersion: link.itemVersion };
        if (!metadata) return display(link, "unavailable");
        const sealed = await sealWalletPasskey(itemKey(), vaultId(), link.entry.id, metadata);
        if (!active()) return;
        await lookupRequest(link, "save", { sealed, until: result.until, proof: result.proof,
          ...(reference ? { reference } : { binding: metadata.binding }) });
        if (active()) await load(() => true, link.entry);
      } catch {
        if (active()) status.textContent = "Unable to complete the openWallet action. Refresh the login to retry.";
      } finally {
        button.disabled = false;
      }
    };
  }
  confirm.addEventListener("click", walletAction("confirm", "confirmed", confirm));
  linkButton.addEventListener("click", walletAction("link", "approved", linkButton));

  form.addEventListener("submit", run(async active => {
    const link = state;
    if (!link?.available || !link.origin || !valid(link.entry)) return;
    const reference = parseWalletReference({ provider: "openWallet", version: walletPreviewVersion,
      credentialRef: input.value.trim(), origin: link.origin });
    if (!reference) {
      status.textContent = "Enter a valid opaque wallet reference.";
      return;
    }
    const sealed = await sealWalletPasskey(itemKey(), vaultId(), link.entry.id, reference);
    if (!active() || !valid(link.entry) || !details.open) return;
    const result = await api(path(link.entry), { method: "PUT", payload: {
      ...payload(link), reference, sealed,
    } });
    if (!active() || !valid(link.entry) || !details.open) return;
    form.reset();
    if (result.status === "approved") return load(active, link.entry);
    status.textContent = result.status === "cancelled" ? "Linking cancelled." : "OpenWallet handoff is unavailable.";
  }, "The wallet could not approve that link. Check the account and exact website origin."));

  function invalidateMatch(link) {
    if (link.legacy) return;
    clearTimeout(expiry);
    if (document.activeElement === use) refresh.focus();
    display(link, "unavailable");
  }

  use.addEventListener("click", run(async active => {
    const link = state;
    if (!link?.reference || use.hidden || link.reference.origin !== link.origin || !valid(link.entry)) return;
    const request = generation;
    const currentLink = () => active() && valid(link.entry, request);
    let result;
    try {
      result = await api(path(link.entry), { method: "POST", payload: {
        ...payload(link), reference: link.reference,
      } });
    } catch (error) {
      if (currentLink()) invalidateMatch(link);
      throw error;
    }
    if (!currentLink()) return;
    if (result.status === "unavailable") invalidateMatch(link);
    if (!details.open) return;
    status.textContent = result.status === "handed-off" ? "Continue in openWallet to sign in."
      : result.status === "cancelled" ? "Handoff cancelled." : "OpenWallet handoff is unavailable.";
  }, "The wallet could not authorize this handoff."));

  unlink.addEventListener("click", run(async active => {
    const link = state;
    if (!link?.sealed || !valid(link.entry)) return;
    await api(path(link.entry), { method: "DELETE", payload: payload(link) });
    if (active() && valid(link.entry)) await load(active, link.entry);
  }, "Unable to unlink the passkey."));

  return { reset, show };
}
