import { createHash, createPublicKey } from "node:crypto";
import { mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { configuredPath, exact, readBounded, record, string } from "../src/config/protected-file.ts";
import { approvedQaBinding } from "../src/human-vault/qa-profile.ts";

const source = new URL("../extensions/chromium/", import.meta.url);
const localPattern = "https://127.0.0.1/*";
const localOrigin = "https://127.0.0.1:8443";

function chromiumId(value: string) {
  const der = Buffer.from(value, "base64");
  const key = createPublicKey({ key: der, format: "der", type: "spki" });
  if (key.asymmetricKeyType !== "rsa" || key.export({ format: "der", type: "spki" }).toString("base64") !== value) {
    throw new TypeError("Expected a canonical Chromium public key");
  }
  return createHash("sha256").update(der).digest("hex").slice(0, 32)
    .replace(/[a-f0-9]/g, digit => String.fromCodePoint(97 + Number.parseInt(digit, 16)));
}

function bindSource(text: string, origin: string) {
  if (text.split(localOrigin).length !== 2) throw new Error("Unexpected vault origin in Chromium source");
  return text.replace(localOrigin, origin);
}

// Stage only the reviewed runtime files. Write the manifest last so an
// interrupted build cannot be loaded as an extension.
export async function buildQaExtension(approved: unknown, binding: unknown) {
  const { origin, extensionId } = approvedQaBinding(approved);
  const expected = record(binding);
  exact(expected, ["origin", "key"]);
  const key = string(expected.key);
  if (expected.origin !== origin || chromiumId(key) !== extensionId) {
    throw new Error("The extension origin and public key must match the approved QA profile");
  }
  const manifest = JSON.parse(await readFile(new URL("manifest.json", source), "utf8"));
  const [bridge] = manifest.content_scripts;
  const external = manifest.externally_connectable;
  if (manifest.key === key || manifest.content_scripts.length !== 1 || bridge.js.length !== 1 ||
      bridge.js[0] !== "vault-bridge.js" || bridge.matches.length !== 1 || bridge.matches[0] !== localPattern ||
      external.matches.length !== 1 || external.matches[0] !== localPattern || manifest.host_permissions !== undefined) {
    throw new Error("Expected the standalone Chromium manifest and a distinct QA identity");
  }
  manifest.name = "openPass vault fill (QA)";
  manifest.key = key;
  bridge.matches = [origin + "/*"];
  external.matches = [origin + "/*"];
  const files = await Promise.all([
    "checkout-fields.mjs", "login-fields.mjs", "popup.css", "popup.html", "popup.mjs",
    "site-offer.js", "vault-bridge.js", "vault-popup-worker.mjs", "worker.mjs",
  ].map(async name => {
    const text = (await readFile(new URL(name, source), "utf8")).replaceAll("\r\n", "\n");
    const bind = name === "vault-bridge.js" || name === "vault-popup-worker.mjs";
    const content = bind ? bindSource(text, origin) : text;
    if (content.includes(localOrigin)) throw new Error("Unexpected remaining loopback binding");
    return { name, content };
  }));
  // Never take an output path from the command line or a supplied binding.
  const output = await mkdtemp(join(tmpdir(), "openpass-qa-extension-"));
  for (const { name, content } of files) await writeFile(join(output, name), content, { flag: "wx" });
  await writeFile(join(output, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n", { flag: "wx" });
  return output;
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    if (process.argv.length !== 3) throw new TypeError("Expected one public binding file");
    const profile = JSON.parse(readBounded(configuredPath(process.env.OPENPASS_QA_PROFILE_FILE)).toString("utf8"));
    const binding = JSON.parse(readBounded(configuredPath(process.argv[2])).toString("utf8"));
    const output = await buildQaExtension(profile, binding);
    console.log(output);
  } catch {
    console.error("QA build failed. Check the QA profile, absolute binding path and temporary directory.");
    process.exitCode = 1;
  }
}
