import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash, generateKeyPairSync } from "node:crypto";
import { mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { buildQaExtension } from "../../scripts/build-qa-extension.ts";

function qaFixture() {
  const { publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const bytes = publicKey.export({ format: "der", type: "spki" });
  const key = bytes.toString("base64");
  const extensionId = Array.from(createHash("sha256").update(bytes).digest().subarray(0, 16))
    .map(b => String.fromCodePoint(97 + (b >> 4), 97 + (b & 15))).join("");
  const origin = "https://vault.qa.example.test";
  const profile = { origin, extensionId, listenAddress: "127.0.0.1", listenPort: 8443,
    issuer: "https://login.qa.example.test/realms/fixture", clientId: "fixture", renew: true };
  return { profile, binding: { origin, key } };
}

test("the unpacked QA extension binds one approved vault with a separate Chromium identity", async t => {
  const { profile, binding } = qaFixture();
  const { origin, key } = binding;
  const source = new URL("../../extensions/chromium/", import.meta.url);
  const original = JSON.parse(await readFile(new URL("manifest.json", source), "utf8"));
  for (const bad of ["http://vault.qa.example.test", origin + "/other", origin + ":8443",
    "https://*.example.test", "https://127.0.0.1", origin + "?scope=all"]) {
    await assert.rejects(buildQaExtension({ ...profile, origin: bad }, { key, origin: bad }));
  }
  for (const bad of [{ origin: "https://elsewhere.example.test" }, { key: original.key },
    { key: key + "\n" }, { key: "invalid" }, { extra: true }]) {
    await assert.rejects(buildQaExtension(profile, { ...binding, ...bad }));
  }
  await assert.rejects(buildQaExtension(undefined, binding));
  await assert.rejects(buildQaExtension({ ...profile, extensionId: "a".repeat(32) }, binding));
  await assert.rejects(buildQaExtension({ ...profile, extensionId: "dagajpdnnddepkfecedkledlmihefcpa" },
    { origin, key: original.key }));
  const output = await buildQaExtension(profile, binding);
  assert.equal(dirname(output), tmpdir());
  assert.match(basename(output), /^openpass-qa-extension-[a-zA-Z0-9]+$/);
  t.after(() => rm(output, { recursive: true, force: true, maxRetries: 3 }));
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

test("the QA build command creates fresh temporary output and refuses a supplied destination", async t => {
  const directory = await mkdtemp(join(tmpdir(), "qa-extension-cli-"));
  t.after(() => rm(directory, { recursive: true, force: true, maxRetries: 3 }));
  const { profile, binding } = qaFixture();
  const policy = join(directory, "profile.json");
  const input = join(directory, "binding.json");
  await writeFile(policy, JSON.stringify(profile));
  await writeFile(input, JSON.stringify(binding));
  const script = fileURLToPath(new URL("../../scripts/build-qa-extension.ts", import.meta.url));
  const run = (...args: string[]) => spawnSync(process.execPath, [script, input, ...args], {
    env: { ...process.env, TMPDIR: directory, TEMP: directory, TMP: directory, OPENPASS_QA_PROFILE_FILE: policy },
    windowsHide: true, encoding: "utf8", timeout: 15_000,
  });
  const refused = run(join(directory, "caller-selected"));
  assert.equal(refused.status, 1);
  assert.equal(refused.stdout, "");
  assert.deepEqual((await readdir(directory)).sort(), ["binding.json", "profile.json"]);

  const outputs = new Set<string>();
  for (let i = 0; i < 2; i++) {
    const result = run();
    assert.equal(result.status, 0, result.stderr);
    const output = result.stdout.trim();
    assert.equal(dirname(output), directory);
    assert.match(basename(output), /^openpass-qa-extension-[a-zA-Z0-9]+$/);
    assert.equal(JSON.parse(await readFile(join(output, "manifest.json"), "utf8")).key, binding.key);
    outputs.add(output);
  }
  assert.equal(outputs.size, 2);
});
