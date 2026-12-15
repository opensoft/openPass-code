import assert from "node:assert/strict";
import { createHash, generateKeyPairSync } from "node:crypto";
import { mkdtemp, readFile, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { buildQaExtension } from "../../scripts/build-qa-extension.ts";

test("the unpacked QA extension binds one approved vault with a separate Chromium identity", async t => {
  const directory = await mkdtemp(join(tmpdir(), "qa-extension-"));
  t.after(() => rm(directory, { recursive: true, force: true, maxRetries: 3 }));
  const output = join(directory, "browser");
  const { publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const bytes = publicKey.export({ format: "der", type: "spki" });
  const key = bytes.toString("base64");
  const extensionId = Array.from(createHash("sha256").update(bytes).digest().subarray(0, 16))
    .map(b => String.fromCharCode(97 + (b >> 4), 97 + (b & 15))).join("");
  const origin = "https://vault.qa.example.test";
  const profile = { origin, extensionId, listenAddress: "127.0.0.1", listenPort: 8443,
    issuer: "https://login.qa.example.test/realms/fixture", clientId: "fixture", renew: true };
  const binding = { origin, key };
  const source = new URL("../../extensions/chromium/", import.meta.url);
  const original = JSON.parse(await readFile(new URL("manifest.json", source), "utf8"));
  for (const bad of ["http://vault.qa.example.test", origin + "/other", origin + ":8443",
    "https://*.example.test", "https://127.0.0.1", origin + "?scope=all"]) {
    await assert.rejects(buildQaExtension(output, { ...profile, origin: bad }, { key, origin: bad }));
  }
  for (const bad of [{ origin: "https://elsewhere.example.test" }, { key: original.key },
    { key: key + "\n" }, { key: "invalid" }, { extra: true }]) {
    await assert.rejects(buildQaExtension(output, profile, { ...binding, ...bad }));
  }
  await assert.rejects(buildQaExtension(output, undefined, binding));
  await assert.rejects(buildQaExtension(output, { ...profile, extensionId: "a".repeat(32) }, binding));
  await assert.rejects(buildQaExtension(output, { ...profile, extensionId: "dagajpdnnddepkfecedkledlmihefcpa" },
    { origin, key: original.key }));
  assert.deepEqual(await readdir(directory), []);
  await buildQaExtension(output, profile, binding);
  await assert.rejects(buildQaExtension(output, profile, binding), { code: "EEXIST" });
  const manifest = JSON.parse(await readFile(join(output, "manifest.json"), "utf8"));
  assert.equal(manifest.key, key);
  assert.equal(manifest.host_permissions, undefined);
  assert.deepEqual(manifest.permissions, original.permissions);
  assert.deepEqual(manifest.optional_host_permissions, original.optional_host_permissions);
  assert.deepEqual(manifest.content_scripts[0].matches, [origin + "/*"]);
  assert.deepEqual(manifest.externally_connectable.matches, [origin + "/*"]);
  const files = await readdir(output);
  assert.equal(files.length, 10);
  for (const file of files.filter(name => name !== "manifest.json")) {
    const current = (await readFile(new URL(file, source), "utf8")).replaceAll("\r\n", "\n");
    assert.equal(await readFile(join(output, file), "utf8"), current.replace("https://127.0.0.1:8443", origin));
  }
});
