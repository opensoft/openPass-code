import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const entry = fileURLToPath(new URL("../../src/developer/env-cli.ts", import.meta.url));

test("standalone environment runs an executable with only explicitly scoped secrets", t => {
  const directory = mkdtempSync(join(tmpdir(), "openpass-developer-environment-"));
  t.after(() => rmSync(directory, { force: true, recursive: true }));
  const file = join(directory, "environment.opdev");
  const tampered = join(directory, "modified.opdev");
  const launched = join(directory, "child-launched");
  const secret = "fixture-token-" + randomBytes(24).toString("base64url");
  const unused = "unused-fixture-" + randomBytes(24).toString("base64url");
  const passphrase = randomBytes(24).toString("base64url");
  const inherited = "unrelated-parent-" + randomBytes(16).toString("hex");
  const hash = createHash("sha256").update(secret).digest("hex");

  function cli(args: string[], input: string, expected: number) {
    const result = spawnSync(process.execPath, [entry, ...args], {
      cwd: directory, env: { ...process.env, OPENPASS_PARENT_FIXTURE: inherited },
      input, encoding: "utf8", timeout: 10_000,
    });
    assert.ifError(result.error);
    for (const value of [secret, unused, passphrase, inherited]) {
      assert.ok(!(result.stdout + result.stderr).includes(value), "CLI output contained fixture input");
    }
    assert.equal(result.status, expected, result.stderr);
    assert.equal(result.stdout, "");
    return result.stderr;
  }

  const seal = ["seal", file, "testing"];
  const input = JSON.stringify({ passphrase, secrets: { api: secret, unused } });
  assert.match(cli(seal, input, 0), /sealed/);
  const sealed = readFileSync(file);
  for (const value of [secret, unused, passphrase]) assert.equal(sealed.includes(value), false);
  if (process.platform !== "win32") {
    assert.equal(statSync(file).mode & 0o777, 0o600);
  }
  cli(seal, input, 1);
  assert.deepEqual(readFileSync(file), sealed);

  const script = [
    'const assert = require("node:assert/strict");',
    'const { createHash } = require("node:crypto");',
    'const { writeFileSync } = require("node:fs");',
    'const actual = process.env.API_TOKEN;',
    'assert.equal(createHash("sha256").update(actual).digest("hex"), process.argv[1]);',
    'assert.equal(process.env.UNUSED_TOKEN, undefined);',
    'assert.equal(process.env.OPENPASS_PARENT_FIXTURE, undefined);',
    'assert.equal(process.argv[3], "literal $VALUE & | > <");',
    'writeFileSync(process.argv[2], "ran with selected secret");',
    'process.stdout.write(actual); process.stderr.write(actual);',
    'process.exitCode = Number(process.argv[4]);',
  ].join("\n");
  const reference = "API_TOKEN=openpass://testing/api";
  const run = ["run", file, "testing"];
  const child = ["--", process.execPath, "-e", script, hash, launched, "literal $VALUE & | > <"];
  const attempt = (refs: string[], selected = run, password = passphrase) =>
    cli([...selected, ...refs, ...child, "0"], password + "\r\n", 1);

  attempt(["API_TOKEN=openpass://prod/api"]);
  attempt(["API_TOKEN=openpass://testing/missing"]);
  attempt([reference, "SECOND_TOKEN=openpass://testing/missing"]);
  attempt([reference, reference]);
  attempt([reference], run, "different-passphrase-fixture");
  attempt(["API_TOKEN=openpass://prod/api"], ["run", file, "prod"]);
  const changed = Buffer.from(sealed);
  changed[changed.length - 1] = changed.at(-1)! ^ 0xff;
  writeFileSync(tampered, changed);
  attempt([reference], ["run", tampered, "testing"]);
  cli([...run, reference, "--", "relative-executable"], passphrase, 1);
  assert.deepEqual(readdirSync(directory).sort((a, b) => a.localeCompare(b)), ["environment.opdev", "modified.opdev"]);

  cli([...run, reference, ...child, "42"], passphrase + "\n", 42);
  assert.equal(readFileSync(launched, "utf8"), "ran with selected secret");
  assert.match(cli([...run, reference, ...child, "0"], passphrase, 0), /child completed/);
  for (const name of readdirSync(directory)) {
    const bytes = readFileSync(join(directory, name));
    for (const value of [secret, unused, passphrase]) assert.ok(!bytes.includes(value));
  }
});
