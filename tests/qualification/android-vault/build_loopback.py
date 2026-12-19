"""Build a transient emulator-only shell. Trust just the current fixture's public certificate."""
from pathlib import Path
import shutil
import sys
from zipfile import ZipFile

from run import EXE, HERE, TOOLS, compile_probe, run, sign_copies

PACKAGE = "one.opensoft.openpass.webviewtest"


def build(directory, port):
    if not 1024 <= port <= 65535:
        raise ValueError("Invalid loopback port")
    public = (directory / "fixture.pem").read_bytes()
    if public.count(b"-----BEGIN ") != 1 or not public.startswith(b"-----BEGIN CERTIFICATE-----"):
        raise ValueError("Expected a public certificate")
    source = HERE / "loopback"
    generated = directory / "Fixture.java"
    generated.write_text(f"package {PACKAGE}; final class Fixture {{ static final int PORT = {port}; }}")
    resources = directory / "res"
    (resources / "xml").mkdir(parents=True)
    (resources / "raw").mkdir()
    shutil.copyfile(source / "network.xml", resources / "xml/network.xml")
    (resources / "raw/fixture.pem").write_bytes(public)
    compiled = directory / "resources.zip"
    run(TOOLS / ("aapt2" + EXE), "compile", "--dir", resources, "-o", compiled)
    raw = compile_probe(directory, source, [source / "Loopback.java", generated], compiled)
    with ZipFile(raw, "a") as apk:
        apk.write(directory / "classes.dex", "classes.dex")
    aligned = directory / "loopback.apk"
    run(TOOLS / ("zipalign" + EXE), "4", raw, aligned)
    sign_copies(directory, [(PACKAGE, aligned)])


if __name__ == "__main__":
    build(Path(sys.argv[1]), int(sys.argv[2]))
