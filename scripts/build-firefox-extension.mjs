import { copyFile, mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const source = new URL("../extensions/chromium/", import.meta.url);

export async function buildFirefoxExtension(output) {
  const manifest = JSON.parse(await readFile(new URL("manifest.json", source), "utf8"));
  delete manifest.key;
  delete manifest.minimum_chrome_version;
  delete manifest.externally_connectable;
  const extension = {
    ...manifest,
    background: { scripts: ["firefox-background.mjs"], type: "module" },
    host_permissions: manifest.content_scripts.flatMap(script => script.matches),
    browser_specific_settings: {
      gecko: {
        id: "openpass-vault@opensoft.one",
        strict_min_version: "153.0",
        data_collection_permissions: { required: ["none"] },
      },
    },
  };

  await mkdir(dirname(output), { recursive: true });
  await mkdir(output);
  for (const file of [
    "firefox-background.mjs",
    "login-fields.mjs",
    "popup.css",
    "popup.html",
    "popup.mjs",
    "site-offer.js",
    "vault-bridge.js",
    "vault-popup-worker.mjs",
  ]) {
    await copyFile(new URL(file, source), join(output, file));
  }
  await writeFile(join(output, "manifest.json"), JSON.stringify(extension, null, 2) + "\n");
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  if (process.argv.length !== 2) throw new Error("The build writes to dist/firefox and takes no arguments.");
  const output = fileURLToPath(new URL("../dist/firefox", import.meta.url));
  await buildFirefoxExtension(output);
  console.log(output);
}
