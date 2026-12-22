"""Inspect the vault packaging offline. The command-line check also requires a valid signature."""
import argparse
import os
from pathlib import Path
import re
import subprocess
from xml.etree import ElementTree as ET

ANDROID = "{http://schemas.android.com/apk/res/android}"
VAULT = "one.opensoft.openpass.vault"
KEY_CHECK = "one.opensoft.openpass.keycheck.KeyCheck"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def check_qa_link(app, host):
    labels = host.split(".")
    require(len(host) <= 253 and len(labels) > 1 and re.fullmatch(r"[a-z]{2,63}", labels[-1])
            and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels),
            "Expected an exact App Link host")
    links = [(activity, route) for activity in app
             if activity.tag in ("activity", "activity-alias")
             for route in activity.findall("intent-filter[data]")]
    require(len(links) == 1, "Expected one App Link filter")
    activity, route = links[0]
    require(activity.tag == "activity" and activity.get(ANDROID + "name") == VAULT + ".VaultActivity"
            and activity.get(ANDROID + "exported") == "true"
            and route.get(ANDROID + "autoVerify") == "true", "Expected the vault App Link activity")
    actions = [item.get(ANDROID + "name") for item in route.findall("action")]
    categories = {item.get(ANDROID + "name") for item in route.findall("category")}
    require(actions == ["android.intent.action.VIEW"] and categories == {
        "android.intent.category.DEFAULT", "android.intent.category.BROWSABLE"
    }, "Expected a browsable App Link")
    require([data.attrib for data in route.findall("data")] == [{
        ANDROID + "scheme": "https", ANDROID + "host": host, ANDROID + "path": "/auth/android/return"
    }], "Unexpected App Link destination")


def check_manifest(manifest, isolated_qa=None):
    app, = manifest.findall("application")
    if isolated_qa is None:
        require(manifest.get("package") == VAULT, "Expected the openPass Vault package")
    else:
        expected, host = isolated_qa
        require(re.fullmatch(re.escape(VAULT) + r"\.qa[a-z0-9_]*", expected)
                and manifest.get("package") == expected, "Expected a separate openPass Vault QA package")
        check_qa_link(app, host)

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


def check_built_apk(apk, isolated_qa=None):
    cmdline = Path(os.environ["ANDROID_HOME"]) / "cmdline-tools/latest"

    def xml(*args):
        return ET.fromstring(run(java(), f"-Dcom.android.sdklib.toolsdir={cmdline}", "-cp",
                                 cmdline / "lib/apkanalyzer-classpath.jar",
                                 "com.android.tools.apk.analyzer.ApkAnalyzerCli", *args, apk))

    run(tools() / ("zipalign" + EXE), "-c", "-P", "16", "4", apk)
    reference = check_manifest(xml("manifest", "print"), isolated_qa)
    resources = run(tools() / ("aapt2" + EXE), "dump", "resources", apk)
    check_exclusions(xml("resources", "xml", "--file", extraction_path(reference, resources)))


def check_package(apk, isolated_qa=None):
    run(java(), "-jar", tools() / "lib/apksigner.jar", "verify", apk)
    check_built_apk(apk, isolated_qa)
    if isolated_qa is not None:
        print("Isolated QA package and HTTPS App Link match.")
    print("Signed vault APK passed signature, alignment, private Key Check and backup policy checks.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("apk", type=Path)
    parser.add_argument("--isolated-qa", nargs=2, metavar=("PACKAGE", "HOST"),
                        help="Require this exact QA package and its Android sign-in return host")
    args = parser.parse_args()
    check_package(args.apk.resolve(strict=True), args.isolated_qa)
