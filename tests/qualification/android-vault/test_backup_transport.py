"""Exercise Android's local and Google device-transfer test transports on a disposable AVD."""
import hashlib
import os
from pathlib import Path
import re
import secrets
import shlex
import sys
import tempfile
from zipfile import ZipFile

from check_package import check_built_apk
from run import APP, EXE, HERE, ROOT, SDK, TOOLS, compile_probe, run, sign_copies

CONTROL = "test.openpass.transfer"
LOCAL = "com.android.localtransport/.LocalTransport"
MIGRATE = "com.google.android.gms/.backup.migrate.service.D2dTransport"
GOOGLE = "com.google.android.gms/.backup.BackupTransportService"
PARAMETERS = "backup_local_transport_parameters"
TEST_MODE = "backup_enable_d2d_test_mode"


def require(condition, detail):
    if not condition:
        raise RuntimeError(detail)


def packages(folder):
    apk, = (ROOT / "clients/android-vault/build/outputs/apk/release").glob("*-unsigned.apk")
    check_built_apk(apk)
    manifest = run(TOOLS / ("aapt2" + EXE), "dump", "xmltree", "--file", "AndroidManifest.xml", apk)
    require(re.findall(r':host\([^)]*\)="([^"]+)"', manifest) == ["vault.invalid"], "Use vault.invalid")
    source = HERE / "transfer"
    resources = folder / "resources.zip"
    run(TOOLS / ("aapt2" + EXE), "compile", "--dir", source / "res", "-o", resources)
    raw = compile_probe(folder, source, [source / "TransferProbe.java"], resources)
    with ZipFile(raw, "a") as probe:
        probe.write(folder / "classes.dex", "classes.dex")
    aligned = folder / "control.apk"
    run(TOOLS / ("zipalign" + EXE), "4", raw, aligned)
    return sign_copies(folder, [(APP, apk), (CONTROL, aligned)])


def exercise(serial, avd, copies):
    port = int(os.environ["ANDROID_ADB_SERVER_PORT"])
    require(1024 < port < 65536 and port != 5037, "Use a dedicated ADB server")
    require(re.fullmatch(r"emulator-\d+", serial) and re.fullmatch(r"OpenPass_A03_Backup\w+", avd),
            "Select a disposable OpenPass_A03_Backup AVD")
    client = (SDK / "platform-tools" / ("adb" + EXE), "-P", str(port))

    def adb(*args):
        return run(*client, "-s", serial, *args)

    def shell(*args):
        return adb("shell", *args)

    def bm(*args):
        return shell("bmgr", *args)

    def identity():
        rows = run(*client, "devices").splitlines()[1:]
        require(len(rows) == 1 and rows[0].split() == [serial, "device"], "Expected one ready emulator")
        require(adb("emu", "avd", "name").splitlines()[0] == avd
                and shell("getprop", "ro.kernel.qemu") == "1"
                and shell("getprop", "ro.hardware") == "ranchu"
                and shell("getprop", "sys.boot_completed") == "1"
                and re.findall(r"Accounts: (\d+)", shell("dumpsys", "account")) == ["0"],
                "Require a booted stock test emulator without accounts")
        return shell("cat", "/proc/sys/kernel/random/boot_id")

    boot = identity()

    def guard():
        require(boot and identity() == boot, "Emulator changed")

    def select(name):
        require("Selected transport " + name in bm("transport", name)
                and "* " + name in bm("list", "transports"), "Expected " + name)

    def verify(pkg):
        path = shell("pm", "path", pkg).removeprefix("package:")
        require(re.fullmatch(r"/data/app/[A-Za-z0-9.=~_/-]+/base.apk", path)
                and shell("sha256sum", path).split()[0] == hashlib.sha256(copies[pkg].read_bytes()).hexdigest(),
                "Expected the disposable APK")

    def install():
        guard()
        for pkg, path in copies.items():
            require(not shell("pm", "list", "packages", pkg), "Package already present")
            require("Success" in adb("install", "--no-incremental", "-t", path).splitlines(), "Install failed")
            verify(pkg)

    def uninstall():
        guard()
        for pkg in (CONTROL, APP):
            verify(pkg)
            require("Success" in shell("pm", "uninstall", "--user", "0", pkg).splitlines()
                    and not shell("pm", "list", "packages", pkg), "Package removal failed")

    def probe(pkg, operation, marker, count):
        target = CONTROL + "/.TransferProbe" + ("$Control" if pkg == CONTROL else "")
        lines = shell("am", "instrument", "-w", "-r", "-e", "operation", operation,
                      "-e", "marker", marker, shlex.quote(target)).splitlines()
        require("INSTRUMENTATION_CODE: -1" in lines
                and f"INSTRUMENTATION_RESULT: markers={count}" in lines, f"Unexpected {pkg} {operation} result")

    def check_round(transport):
        install()
        markers = {pkg: secrets.token_hex(16) for pkg in copies}
        for pkg, marker in markers.items():
            probe(pkg, "write", marker, 4)
            probe(pkg, "read", marker, 4)
        require("* " + transport in bm("list", "transports"), "Transport changed")
        # A successful overall job can still include a failed package.
        started = shell("date", "+%m-%dT%H:%M:%S.%3N").replace("T", " ")
        result = bm("backupnow", CONTROL, APP)
        require(f"Package {CONTROL} with result: Success" in result.splitlines(), "Control backup failed")
        if transport == LOCAL:
            require(f"Package {APP} with result: Backup is not allowed" in result.splitlines(),
                    "Expected Backup Manager to refuse the vault")
        else:
            reason = f"[D2dTransport] Package {APP} doesn't have any backup data."
            require(f"Package {APP} with result: Transport rejected package" in result
                    and reason in shell("logcat", "-d", "-T", shlex.quote(started), "-s", "Backup:I"), "No proof of an empty transfer")
        uninstall()
        if transport == MIGRATE:
            select(GOOGLE)  # Google's test mode restores the staged device transfer on reinstall.
        install()
        probe(CONTROL, "read", markers[CONTROL], 4)
        probe(APP, "read", markers[APP], 0)
        print(transport, "restored control 4/4, vault 0/4", flush=True)

    require(not shell("pm", "list", "packages", "one.opensoft.openpass")
            and not shell("pm", "list", "packages", CONTROL)
            and bm("enabled").endswith("currently disabled")
            and all(shell("settings", "get", "secure", key) == "null" for key in (PARAMETERS, TEST_MODE)),
            "Start with a fresh emulator")
    transports = bm("list", "transports")
    require("* " + GOOGLE in transports and LOCAL in transports and MIGRATE in transports,
            "Wait for the Google backup and migration transports on a new AVD")
    try:
        select(LOCAL)
        shell("settings", "put", "secure", PARAMETERS, "is_encrypted=true")
        bm("enable", "true")
        check_round(LOCAL)
        for pkg in copies:
            bm("wipe", LOCAL, pkg)
        uninstall()
        shell("settings", "delete", "secure", PARAMETERS)
        shell("settings", "put", "secure", TEST_MODE, "1")
        require(shell("settings", "get", "secure", TEST_MODE) == "1", "D2D test mode unavailable")
        select(MIGRATE)
        require("Initialization result: 0" in bm("init", MIGRATE), "Could not initialize D2D")
        check_round(MIGRATE)
        uninstall()
        require("Initialization result: 0" in bm("init", MIGRATE), "Could not clear D2D")
    finally:
        guard()
        bm("enable", "false")
        shell("settings", "delete", "secure", TEST_MODE)
        shell("settings", "delete", "secure", PARAMETERS)
        select(GOOGLE)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="openpass-backup-") as scratch:
        exercise(*sys.argv[1:], packages(Path(scratch)))
