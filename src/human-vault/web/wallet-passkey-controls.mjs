import { openWalletPasskey, sealWalletPasskey } from "./crypto.mjs";
import { parseWalletReference, walletPreviewVersion, walletSite } from "./wallet-reference.mjs";

export function createWalletPasskeyControls({ api, run, current, vaultId, itemKey }) {
  const details = document.querySelector("#wallet-passkey");
  const status = document.querySelector("#wallet-passkey-status");
  const form = document.querySelector("#wallet-passkey-form");
  const input = document.querySelector("#wallet-passkey-reference");
  const use = document.querySelector("#wallet-passkey-use");
  const unlink = document.querySelector("#wallet-passkey-unlink");
  const refresh = document.querySelector("#wallet-passkey-refresh");
  let state;

  function reset() {
    state = undefined;
    details.hidden = true;
    details.open = false;
    status.textContent = "";
    form.reset();
    form.hidden = true;
    use.hidden = true;
    unlink.hidden = true;
  }

  function show(entry) {
    details.hidden = entry.archived || entry.summary?.type !== "login";
  }

  function path(entry) {
    return "/v1/vault/" + vaultId() + "/items/" + entry.id + "/wallet-passkey";
  }

  async function load(active, entry) {
    const saved = await api(path(entry));
    if (!active() || current() !== entry || !details.open) return;
    if (saved.itemVersion !== entry.version) {
      state = undefined;
      form.hidden = true;
      use.hidden = true;
      unlink.hidden = true;
      status.textContent = "The item changed. Reopen it to refresh the link.";
      return;
    }
    let reference = null;
    if (saved.sealed) {
      try {
        reference = parseWalletReference(await openWalletPasskey(itemKey(), vaultId(), entry.id, saved.sealed));
      } catch {
        // The reference is optional. Keep the item available if its link cannot be opened.
      }
    }
    if (!active() || current() !== entry || !details.open) return;
    const origin = walletSite(entry.summary.website);
    state = { ...saved, entry, reference, origin };
    form.hidden = !saved.available || !origin;
    use.hidden = !saved.available || !reference || reference.origin !== origin;
    unlink.hidden = !saved.sealed;
    if (saved.sealed && (!reference || reference.origin !== origin)) {
      status.textContent = "This link is unavailable for the saved website. You can remove it.";
    } else if (!saved.available) {
      status.textContent = saved.sealed ? "Passkey linked. OpenWallet handoff is unavailable." : "OpenWallet handoff is unavailable.";
    } else if (!origin) {
      status.textContent = "A saved HTTPS website is required for linking.";
    } else {
      status.textContent = saved.sealed ? "Passkey linked for " + origin + "." : "Link an approved reference for " + origin + ".";
    }
  }

  const refreshLink = run(async active => {
    const entry = current();
    if (entry && !details.hidden && details.open) await load(active, entry);
  }, "Unable to read the wallet passkey link.");

  details.addEventListener("toggle", () => {
    if (details.open) void refreshLink();
  });
  refresh.addEventListener("click", refreshLink);

  form.addEventListener("submit", run(async active => {
    const link = state;
    if (!link?.available || !link.origin || current() !== link.entry) return;
    const reference = parseWalletReference({ provider: "openWallet", version: walletPreviewVersion,
      credentialRef: input.value.trim(), origin: link.origin });
    if (!reference) {
      status.textContent = "Enter a valid opaque wallet reference.";
      return;
    }
    const sealed = await sealWalletPasskey(itemKey(), vaultId(), link.entry.id, reference);
    if (!active() || current() !== link.entry || !details.open) return;
    const result = await api(path(link.entry), { method: "PUT", payload: {
      itemVersion: link.itemVersion, revision: link.revision, reference, sealed,
    } });
    if (!active() || current() !== link.entry || !details.open) return;
    form.reset();
    if (result.status === "approved") return load(active, link.entry);
    status.textContent = result.status === "cancelled" ? "Linking cancelled." : "OpenWallet handoff is unavailable.";
  }, "The wallet could not approve that link. Check the account and exact website origin."));

  use.addEventListener("click", run(async active => {
    const link = state;
    if (!link?.available || !link.reference || link.reference.origin !== link.origin || current() !== link.entry) return;
    const result = await api(path(link.entry), { method: "POST", payload: {
      itemVersion: link.itemVersion, revision: link.revision, reference: link.reference,
    } });
    if (!active() || current() !== link.entry || !details.open) return;
    if (result.status === "handed-off") {
      status.textContent = "Continue in openWallet to sign in.";
    } else {
      status.textContent = result.status === "cancelled" ? "Handoff cancelled." : "OpenWallet handoff is unavailable.";
    }
  }, "The wallet could not authorize this handoff."));

  unlink.addEventListener("click", run(async active => {
    const link = state;
    if (!link?.sealed || current() !== link.entry) return;
    await api(path(link.entry), { method: "DELETE", payload: { itemVersion: link.itemVersion, revision: link.revision } });
    if (active() && current() === link.entry && details.open) await load(active, link.entry);
  }, "Unable to unlink the passkey."));

  return { reset, show };
}
