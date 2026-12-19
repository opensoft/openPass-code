"""Run the standalone vault lifecycle on a fresh, explicitly selected test AVD."""
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
from zipfile import ZipFile, ZIP_DEFLATED

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
APP = "one.opensoft.openpass.vault"
SDK = Path(os.environ["ANDROID_HOME"])
JDK = Path(os.environ["JAVA_HOME"]) / "bin"
TOOLS = SDK / "build-tools/35.0.0"
PLATFORM = SDK / "platforms/android-36/android.jar"
EXE = ".exe" if os.name == "nt" else ""
JAVA = JDK / ("java" + EXE)


def run(*args, **kwargs):
    return subprocess.run(args, check=True, timeout=90, capture_output=True,
                          encoding="utf-8", errors="replace", **kwargs).stdout.strip()


def compile_probe(directory, source, classes_to_build, *resources):
    classes = directory / "classes"
    classes.mkdir()
    run(JDK / ("javac" + EXE), "--release", "17", "-cp", PLATFORM, "-d", classes,
        *classes_to_build)
    run(JAVA, "-cp", TOOLS / "lib/d8.jar", "com.android.tools.r8.D8", "--min-api", "31",
        "--lib", PLATFORM, "--output", directory, *classes.rglob("*.class"))
    raw = directory / "instrumentation.apk"
    run(TOOLS / ("aapt2" + EXE), "link", "-I", PLATFORM, "--manifest",
        source / "AndroidManifest.xml", "-o", raw, *resources)
    return raw


def build_test(directory):
    raw = compile_probe(directory, HERE, [HERE / "VaultReturnProbe.java", HERE / "AuthTabFixture.java"])
    web = ROOT / "src/human-vault/web"
    page = (web / "index.html").read_text(encoding="utf-8")
    entry = '<script type="module" src="/assets/vault.mjs"></script>'
    if page.count(entry) != 1:
        raise ValueError("Expected the standalone vault entry point")
    with ZipFile(raw, "a", compression=ZIP_DEFLATED) as apk:
        apk.write(directory / "classes.dex", "classes.dex")
        for name, script in [("index", "fixture"), ("approval", "approval")]:
            tag = f'<script src="/assets/{script}.js"></script>'
            apk.writestr(f"assets/{name}.html", page.replace(entry, tag + entry))
            apk.write(HERE / f"{script}.js", f"assets/assets/{script}.js")
        apk.writestr("assets/assets/extension-binding.mjs", 'export const extensionId = "", vaultOrigin = null;')
        for asset in web.iterdir():
            if asset.suffix in {".mjs", ".css"} and asset.name != "extension-binding.mjs":
                apk.write(asset, "assets/assets/" + asset.name)
    aligned = directory / "aligned.apk"
    run(TOOLS / ("zipalign" + EXE), "4", raw, aligned)
    return aligned


def test_copies(directory):
    release = ROOT / "clients/android-vault/build/outputs/apk/release"
    app, = release.glob("*-unsigned.apk")
    manifest = run(TOOLS / ("aapt2" + EXE), "dump", "xmltree", "--file", "AndroidManifest.xml", app)
    if f'package="{APP}"' not in manifest or re.findall(r':host\([^)]*\)="([^"]+)"', manifest) != ["vault.invalid"]:
        raise ValueError("Use the reserved vault.invalid build")
    probe = build_test(directory)
    return sign_copies(directory, [(APP, app), (APP + ".test", probe)])


def sign_copies(directory, packages):
    # A fresh signing identity is confined to the disposable copies.
    key = directory / "test.p12"
    env = dict(os.environ, OPENPASS_FIXTURE_PASS=secrets.token_hex(32))
    run(JDK / ("keytool" + EXE), "-genkeypair", "-keystore", key, "-storetype", "PKCS12",
        "-alias", "fixture", "-storepass:env", "OPENPASS_FIXTURE_PASS", "-keypass:env",
        "OPENPASS_FIXTURE_PASS", "-dname", "CN=Disposable openPass emulator",
        "-keyalg", "RSA", "-keysize", "2048", "-validity", "1", env=env)
    signer = (JAVA, "-jar", TOOLS / "lib/apksigner.jar")
    copies = {}
    for package, source in packages:
        target = directory / (package + ".apk")
        run(*signer, "sign", "--ks", key, "--ks-pass", "env:OPENPASS_FIXTURE_PASS",
            "--out", target, source, env=env)
        run(*signer, "verify", target)
        copies[package] = target
    key.unlink()
    return copies


def main(serial, avd):
    if not re.fullmatch(r"emulator-\d+", serial) or not avd.startswith("OpenPass_A03_"):
        raise ValueError("Select a dedicated OpenPass_A03_ emulator")

    def adb(*args):
        return run(SDK / "platform-tools" / ("adb" + EXE), "-P",
                   os.environ.get("ANDROID_ADB_SERVER_PORT", "5037"), "-s", serial, *args)

    def verify_device():
        if (adb("emu", "avd", "name").splitlines()[0] != avd
                or adb("shell", "getprop", "ro.kernel.qemu") != "1"
                or not adb("shell", "getprop", "ro.hardware").startswith("ranchu")):
            raise RuntimeError("Unexpected emulator")

    def require_empty():
        if adb("shell", "pm", "list", "packages", "one.opensoft.openpass"):
            raise RuntimeError("Use a fresh AVD with no openPass installation")

    verify_device()
    require_empty()
    with tempfile.TemporaryDirectory(prefix="openpass-emulator-") as scratch:
        copies = test_copies(Path(scratch))
        verify_device()
        require_empty()
        installed = []
        try:
            for package, path in copies.items():
                if "Success" not in adb("install", "-t", "--no-incremental", path).splitlines():
                    raise RuntimeError("Test installation failed")
                installed.append(package)
            result = adb("shell", "am", "instrument", "-w", "-r", APP + ".test/.VaultReturnProbe")
            lines = result.splitlines()
            for line in lines:
                if line.startswith(("INSTRUMENTATION_RESULT: ", "INSTRUMENTATION_CODE: ")):
                    print(line)
            if "INSTRUMENTATION_RESULT: result=PASS" not in lines or "INSTRUMENTATION_CODE: -1" not in lines:
                raise RuntimeError("Vault lifecycle failed")
        finally:
            verify_device()
            for package in reversed(installed):
                adb("uninstall", package)
            if adb("shell", "pm", "list", "packages", "one.opensoft.openpass"):
                raise RuntimeError("Check disposable emulator cleanup")


if __name__ == "__main__":
    main(*sys.argv[1:])
