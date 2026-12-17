"""Build an isolated diagnostic with local Android SDK tools. Never use a product key."""
from pathlib import Path
from tempfile import TemporaryDirectory
import hashlib
import os
import secrets
import subprocess
import sys
import zipfile


def build(output):
    source = Path(__file__).resolve().parent
    sdk = Path(os.environ["ANDROID_HOME"])
    tools = sdk / "build-tools" / "36.1.0"
    jar = sdk / "platforms" / "android-31" / "android.jar"
    suffix = ".exe" if os.name == "nt" else ""
    output = output.resolve()
    if output.exists():
        raise FileExistsError(output)
    output.parent.mkdir(exist_ok=True, parents=True)
    with TemporaryDirectory() as tmp:
        work = Path(tmp)

        def run(*args, env=None):
            subprocess.run(args, cwd=work, check=True, env=env)

        classes = work / "classes"
        classes.mkdir()
        aapt = tools / ("aapt2" + suffix)
        run(aapt, "compile", "--dir", source / "res", "-o", "res.zip")
        run(aapt, "link", "-o", "raw.apk", "-I", jar, "--java", work / "generated",
            "--manifest", source / "AndroidManifest.xml", "res.zip")
        run("javac", "--release", "11", "-encoding", "UTF-8", "-classpath", jar,
            "-d", classes, *sorted((work / "generated").rglob("R.java")),
            *sorted((source / "src").rglob("*.java")))
        run("java", "-cp", tools / "lib/d8.jar", "com.android.tools.r8.D8",
            "--min-api", "31", "--lib", jar, "--output", work, *sorted(classes.rglob("*.class")))
        with zipfile.ZipFile(work / "raw.apk", "a") as bundle:
            bundle.write(work / "classes.dex", "classes.dex")
        align = tools / ("zipalign" + suffix)
        run(align, "-P", "16", "4", "raw.apk", "aligned.apk")
        # Only this disposable build and its children see the random password.
        env = dict(os.environ, CHECK_PASS=secrets.token_urlsafe(32))
        run("keytool", "-genkeypair", "-keystore", "test.p12", "-storetype", "PKCS12",
            "-alias", "keycheck", "-keyalg", "RSA", "-keysize", "3072", "-validity", "365",
            "-storepass:env", "CHECK_PASS", "-dname", "CN=openPass Key Check Disposable QA", env=env)
        signer = ["java", "-jar", tools / "lib/apksigner.jar"]
        run(*signer, "sign", "--ks", "test.p12", "--ks-pass", "env:CHECK_PASS",
            "--v4-signing-enabled", "false", "--out", "test.apk", "aligned.apk", env=env)
        run(*signer, "verify", "--min-sdk-version", "31", "--verbose", "--print-certs", "test.apk")
        run(align, "-c", "-P", "16", "4", "test.apk")
        data = (work / "test.apk").read_bytes()
        with output.open("xb") as f:
            f.write(data)
        print(hashlib.sha256(data).hexdigest(), output.name)


if __name__ == "__main__":
    build(Path(sys.argv[1]))
