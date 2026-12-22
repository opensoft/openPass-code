"""Render the vault header for a deployment paired with a signed Android APK."""
import argparse
from html import escape
from pathlib import Path
import re

from check_package import EXE, java, run, tools

INDEX = Path(__file__).resolve().parents[3] / "src/human-vault/web/index.html"
SLOT = "<!-- android-build -->"


def render(page, badging, package, *, sample_vaults=False):
    manifest = re.search(r"^package: name='([^']+)' .*?versionName='([^']+)'", badging, re.M)
    label = re.search(r"^application-label:'openPass ([^']+)'$", badging, re.M)
    if not manifest or manifest[1] != package or not label:
        raise ValueError("Expected the paired openPass Android package and label")
    if page.count(SLOT) != 1:
        raise ValueError("Expected one Android build slot")
    if sample_vaults and not re.fullmatch(r"one\.opensoft\.openpass\.vault\.qa[a-z0-9_]+", package):
        raise ValueError("Sample vaults require a separate Android QA package")
    marker = " data-sample-vaults" if sample_vaults else ""
    badge = (f'<div class="vault-build"{marker}><b>{escape(label[1])}</b>'
             f'<small>v{escape(manifest[2])}</small></div>')
    return page.replace(SLOT, badge)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk", type=Path)
    parser.add_argument("package", help="Package from this host's Android App Link")
    parser.add_argument("output", type=Path, help="New index.html in the staging directory")
    parser.add_argument("--sample-vaults", action="store_true", help="Show inert sample rows in isolated Android QA")
    args = parser.parse_args()
    run(java(), "-jar", tools() / "lib/apksigner.jar", "verify", args.apk)
    badging = run(tools() / ("aapt2" + EXE), "dump", "badging", args.apk)
    page = render(INDEX.read_text(encoding="utf-8"), badging, args.package, sample_vaults=args.sample_vaults)
    with args.output.open("x", encoding="utf-8", newline="\n") as file:
        file.write(page)
