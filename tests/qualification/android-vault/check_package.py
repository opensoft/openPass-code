"""Inspect the vault packaging offline. The command-line check also requires a valid signature."""
import os
from pathlib import Path
import re
import subprocess
import sys
from xml.etree import ElementTree as ET

ANDROID = "{http://schemas.android.com/apk/res/android}"
VAULT = "one.opensoft.openpass.vault"
KEY_CHECK = "one.opensoft.openpass.keycheck.KeyCheck"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def check_manifest(manifest):
    require(manifest.get("package") == VAULT, "Expected the openPass Vault package")
    app, = manifest.findall("application")
    for flag in ("allowBackup", "fullBackupContent", "usesCleartextTraffic"):
        require(app.get(ANDROID + flag) == "false", f"Expected {flag} disabled")
    for flag in ("debuggable", "testOnly"):
        require(app.get(ANDROID + flag, "false") == "false", f"Unexpected {flag} build")

    activities = app.findall("activity")
    private, = [item for item in activities if item.get(ANDROID + "name") == KEY_CHECK]
    require(private.get(ANDROID + "exported") == "false" and not private.findall("intent-filter"),
            "Key Check must be private")
    aliases = app.findall("activity-alias")
    require(all(alias.get(ANDROID + "targetActivity") != KEY_CHECK for alias in aliases),
            "Unexpected alias for Key Check")
    return app.get(ANDROID + "dataExtractionRules", "")


def extraction_path(reference, resources):
    # Build tools may shorten the filename. Follow the manifest's compiled
    # reference and reject unexamined resource variants.
    match = re.fullmatch(r"@(?:ref/)?(0x[0-9a-fA-F]+)", reference)
    require(match or reference == "@xml/no_transfer", "Missing or unexpected extraction rules")
    expected = match[1] if match else r"0x[0-9a-fA-F]+"
    entries = re.split(r"(?m)^\s*resource ", resources)
    entry, = [s for s in entries if re.match(expected + r"\s+xml/no_transfer\s", s)]
    file, = re.findall(r"\(file\)\s+(res/\S+\.xml)\s+type=XML", entry)
    return file


def check_exclusions(policy):
    require(policy.tag == "data-extraction-rules", "Expected Android data extraction rules")
    require(sorted(child.tag for child in policy) == ["cloud-backup", "device-transfer"],
            "Expected cloud and device-transfer rules")
    for channel in policy:
        excluded = {rule.get("domain") for rule in channel.findall("exclude") if rule.get("path") == "."}
        require({"database", "file", "root", "sharedpref"} <= excluded,
                f"Incomplete {channel.tag} exclusions")


EXE = ".exe" if os.name == "nt" else ""


def java():
    return Path(os.environ["JAVA_HOME"]) / "bin" / ("java" + EXE)


def tools():
    return Path(os.environ["ANDROID_HOME"]) / "build-tools/35.0.0"


def run(*args):
    return subprocess.check_output(args, encoding="utf-8", timeout=60)


def check_built_apk(apk):
    cmdline = Path(os.environ["ANDROID_HOME"]) / "cmdline-tools/latest"

    def xml(*args):
        return ET.fromstring(run(java(), f"-Dcom.android.sdklib.toolsdir={cmdline}", "-cp",
                                 cmdline / "lib/apkanalyzer-classpath.jar",
                                 "com.android.tools.apk.analyzer.ApkAnalyzerCli", *args, apk))

    run(tools() / ("zipalign" + EXE), "-c", "-P", "16", "4", apk)
    reference = check_manifest(xml("manifest", "print"))
    resources = run(tools() / ("aapt2" + EXE), "dump", "resources", apk)
    check_exclusions(xml("resources", "xml", "--file", extraction_path(reference, resources)))


def check_package(apk):
    run(java(), "-jar", tools() / "lib/apksigner.jar", "verify", apk)
    check_built_apk(apk)
    print("Signed vault APK passed signature, alignment, private Key Check and backup policy checks.")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python check_package.py SIGNED_VAULT.apk")
    check_package(Path(sys.argv[1]).resolve(strict=True))
