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
    "1 matching item": "search-results",
    "one matching item": "search-results",
    "vault locked": "locked",
    "could not unlock the vault": "unlock-error",
    "vault recovered": "recovered",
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
        if not focus or not focus.appModule or focus.appModule.appName != "msedge":
            return
        text = " ".join(part.casefold() for part in speechSequence if isinstance(part, str))
        labels = {label for phrase, label in MARKERS.items() if phrase in text}
        if labels:
            with RECEIPT.open("a", encoding="utf-8") as receipt:
                for label in sorted(labels):
                    receipt.write(label + "\n")
