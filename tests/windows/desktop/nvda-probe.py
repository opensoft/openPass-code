import os
from pathlib import Path

import api
import globalPluginHandler
from speech.extensions import pre_speechQueued


RECEIPT = Path(os.environ["OPENPASS_NVDA_RECEIPT"])
MARKERS = {
    "sign in": "sign-in",
    "new item": "new-item",
    "windows desktop fixture": "saved-login",
    "firefox nvda fixture": "saved-login",
    "no matching items": "no-search-results",
    "1 matching item": "search-results",
    "one matching item": "search-results",
    "vault locked": "locked",
    "save prompts for this site": "popup-origin-approval",
    "choose a saved login": "popup-choose",
    "fill selected login": "popup-confirm-fill",
    "login filled": "popup-filled",
    "could not unlock the vault": "unlock-error",
    "vault recovered": "recovered",
    "passkey in openwallet": "wallet-available",
    "checking openwallet": "wallet-checking",
    "refresh passkey link": "wallet-refresh-focus",
    "no matching passkey in openwallet": "wallet-no-match",
    "unlock openwallet to check": "wallet-locked",
    "passkey linked openwallet unavailable": "wallet-linked-unavailable",
    "linked passkey unavailable": "wallet-reference-unavailable",
    "nvda-fixture-protected-password": "protected-value",
    "nvda-fixture-vault-passphrase": "protected-value",
}


class GlobalPlugin(globalPluginHandler.GlobalPlugin):
    def __init__(self):
        super().__init__()
        pre_speechQueued.register(self.capture)
        with RECEIPT.open("a", encoding="utf-8") as receipt:
            receipt.write("ready\n")

    def terminate(self):
        pre_speechQueued.unregister(self.capture)
        super().terminate()

    def capture(self, speechSequence, **kwargs):
        focus = api.getFocusObject()
        if not focus or not focus.appModule or focus.appModule.appName not in {"msedge", "firefox", "chrome", "chromium"}:
            return
        text = " ".join(" ".join(part.casefold().replace("·", " ").split())
                        for part in speechSequence if isinstance(part, str))
        text = text.replace("open wallet", "openwallet")
        labels = {label for phrase, label in MARKERS.items() if phrase in text}
        if "wallet-no-match" in labels:
            labels.discard("wallet-available")
        if labels:
            with RECEIPT.open("a", encoding="utf-8") as receipt:
                for label in sorted(labels):
                    receipt.write(label + "\n")
