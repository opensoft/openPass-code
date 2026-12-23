import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const run = promisify(execFile);
const profiles = {
  oidc: ["extendedKeyUsage=serverAuth", "subjectAltName=IP:127.0.0.1,IP:127.0.0.2,DNS:localhost,DNS:vault.qa.example.test"],
  status: ["extendedKeyUsage=serverAuth", "subjectAltName=IP:127.0.0.1"],
  client: ["extendedKeyUsage=clientAuth"],
};

type Profile = keyof typeof profiles;

async function issueWithOpenSsl(cwd: string, profile: Profile) {
  // OpenSSL 3.0 needs the ca command to set the start time. Keep its index
  // and the self-signed leaf in the same disposable directory as the key.
  // Also configure req locally. Some Windows distributions point to a
  // machine-wide openssl.cnf that is absent outside their own shell.
  const config = [
    "[req]", "distinguished_name=dn", "[dn]", "commonName=Common Name",
    "[ca]", "default_ca=fixture", "[fixture]", "database=index.txt", "serial=serial.txt", "new_certs_dir=.",
    "default_md=sha256", "policy=subject", "x509_extensions=leaf", "[subject]",
    "commonName=supplied", "[leaf]", "basicConstraints=critical,CA:FALSE", ...profiles[profile],
  ].join("\n");
  await writeFile(join(cwd, "fixture.cnf"), config + "\n");
  await writeFile(join(cwd, "index.txt"), "");
  const opts = { cwd, timeout: 10_000, windowsHide: true };
  const name = profile === "client" ? "openpass-broker-fixture" : "127.0.0.1";
  await run("openssl", [
    "req", "-config", "fixture.cnf", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
    "-subj", "/CN=" + name, "-keyout", "key.pem", "-out", "request.pem",
  ], opts);
  // Match the Windows OIDC fixture. A virtual clock can step backwards
  // between issuance and the first handshake. Keep the usual one-day expiry.
  const start = new Date(Date.now() - 60_000).toISOString().slice(0, 19).replace(/\D/g, "") + "Z";
  await run("openssl", [
    "ca", "-config", "fixture.cnf", "-selfsign", "-keyfile", "key.pem", "-rand_serial",
    "-batch", "-notext", "-startdate", start, "-days", "1", "-in", "request.pem", "-out", "cert.pem",
  ], opts);
}

export async function createFixtureTls(profile: Profile) {
  const directory = await mkdtemp(join(tmpdir(), "openpass-test-tls-"));
  try {
    const keyPath = join(directory, "key.pem");
    const certPath = join(directory, "cert.pem");
    // Windows treats a WSL checkout as a network share. Use the existing
    // OpenSSL fixture there so no remote PowerShell script needs to run.
    if (profile === "oidc" && process.platform === "win32" && !new URL(import.meta.url).hostname) {
      const generator = fileURLToPath(new URL("./new-oidc-tls.ps1", import.meta.url));
      await run("pwsh", ["-NoProfile", "-NonInteractive", "-File", generator,
        "-KeyPath", keyPath, "-CertificatePath", certPath], { timeout: 15_000, windowsHide: true });
    } else {
      await issueWithOpenSsl(directory, profile);
    }
    const [key, cert] = await Promise.all([readFile(keyPath), readFile(certPath)]);
    return { key, cert };
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}
