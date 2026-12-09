import os
from pathlib import Path
import re

import api
import globalPluginHandler
from speech.extensions import pre_speechQueued


RECEIPT = Path(os.environ["OPENPASS_EDGE_NVDA_RECEIPT"])
MARKERS = {
    "save prompts for this site": "popup-origin-approval",
    "choose a saved login": "popup-choose",
    "fill selected login": "popup-confirm-fill",
    "login filled": "popup-filled",
}
PROTECTED_VALUES = ("nvdafixtureprotectedpassword", "nvdafixturevaultpassphrase")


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
        if getattr(getattr(focus, "appModule", None), "appName", None) != "msedge":
            return
        text = " ".join(" ".join(part.casefold().split())
                        for part in speechSequence if isinstance(part, str))
        labels = {label for phrase, label in MARKERS.items() if phrase in text}
        compact = re.sub(r"[^a-z0-9]", "", text)
        if any(value in compact for value in PROTECTED_VALUES):
            labels.add("protected-value")
        if labels:
            with RECEIPT.open("a", encoding="utf-8") as receipt:
                for label in sorted(labels):
                    receipt.write(label + "\n")
