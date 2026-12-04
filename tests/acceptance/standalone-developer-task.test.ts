import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { loadDeveloperTask, runDeveloperTask } from "../../src/developer/developer-task.ts";
import { sealEnvironment } from "../../src/developer/environment.ts";

const launcher = fileURLToPath(new URL("../../src/developer/task-cli.ts", import.meta.url));
const digest = (value: string) => createHash("sha256").update(value).digest("hex");

test("standalone developer task exposes a plan and runs only the reviewed script and approved scope", async t => {
  const directory = mkdtempSync(join(tmpdir(), "openpass-developer-task-"));
  t.after(() => rmSync(directory, { force: true, recursive: true }));
  const profile = join(directory, "task.json");
  const script = join(directory, "reviewed.mjs");
  const auditFile = join(directory, "decisions.jsonl");
  const environmentFile = join(directory, "environment.opdev");
  const ran = join(directory, "ran");
  const secret = randomBytes(32).toString("base64url");
  const unselected = randomBytes(32).toString("base64url");
  const passphrase = randomBytes(32).toString("base64url");
  const source = [
    'import assert from "node:assert/strict";',
    'import { createHash } from "node:crypto";',
    'import { writeFileSync } from "node:fs";',
    'assert.deepEqual(Object.keys(process.env).filter(name => name.startsWith("OPENPASS_SECRET_")), ["OPENPASS_SECRET_TEST"]);',
    'const selected = process.env.OPENPASS_SECRET_TEST;',
    'assert.equal(createHash("sha256").update(selected).digest("hex"), ' + JSON.stringify(digest(secret)) + ');',
    'writeFileSync("ran", "fixture outcome");',
    'process.stdout.write(selected); process.stderr.write(selected);',
    'process.exitCode = 42;',
  ].join("\n");
  const config = { task: "synthetic-check", environment: "fixture", environmentFile, script,
    scriptSha256: digest(source), workingDirectory: directory, auditFile,
    bindings: ["OPENPASS_SECRET_TEST=openpass://fixture/key"] };
  writeFileSync(profile, JSON.stringify(config));

  const expected = { task: config.task, environment: config.environment,
    variables: { OPENPASS_SECRET_TEST: "key" }, scriptSha256: config.scriptSha256 };
  function cli(action: string, input: string) {
    const result = spawnSync(process.execPath, [launcher, action, profile], { input, encoding: "utf8", timeout: 5000 });
    assert.ifError(result.error);
    for (const value of [secret, unselected, passphrase]) assert.ok(!(result.stdout + result.stderr).includes(value));
    return result;
  }

  // Simulates a sandbox requesting a plan with no readable script, encrypted file, or audit file.
  const plan = cli("plan", "");
  assert.equal(plan.status, 0);
  assert.deepEqual(JSON.parse(plan.stdout), expected);
  assert.equal(plan.stderr, "");
  const nonInteractive = cli("run", passphrase);
  assert.equal(nonInteractive.status, 1);
  assert.match(nonInteractive.stderr, /requires an attended terminal/);
  assert.equal(existsSync(auditFile), false);

  for (const bindings of [["OPENPASS_SECRET_TEST=openpass://another/key"], ["NODE_OPTIONS=openpass://fixture/key"]]) {
    writeFileSync(profile, JSON.stringify({ ...config, bindings }));
    assert.throws(() => loadDeveloperTask(profile));
  }
  writeFileSync(profile, JSON.stringify(config));
  const task = loadDeveloperTask(profile);
  const encrypted = sealEnvironment("fixture", { passphrase, secrets: { key: secret, other: unselected } });
  writeFileSync(environmentFile, encrypted);
  writeFileSync(script, "process.exitCode = 99;");
  let promptCount = 0;
  await assert.rejects(runDeveloperTask(task, async () => {
    promptCount++;
    return passphrase;
  }), /does not match its approved SHA-256/);
  assert.equal(promptCount, 0);
  assert.equal(existsSync(ran), false);

  writeFileSync(script, source);
  await assert.rejects(runDeveloperTask(task, async () => ""), /Task canceled/);
  assert.equal(existsSync(ran), false);
  await assert.rejects(runDeveloperTask({ ...task, auditFile: directory }, async () => passphrase), /regular audit file/);
  assert.equal(existsSync(ran), false);

  const result = await runDeveloperTask(task, async scope => {
    assert.deepEqual(scope, expected);
    writeFileSync(script, "process.exitCode = 99;");
    return passphrase;
  });
  assert.equal(result, 42);
  assert.equal(readFileSync(ran, "utf8"), "fixture outcome");

  const audit = readFileSync(auditFile, "utf8");
  for (const value of [secret, unselected, passphrase]) {
    assert.ok(!audit.includes(value));
    assert.ok(!encrypted.includes(value));
  }
  const events = audit.trimEnd().split("\n").map(line => JSON.parse(line));
  assert.deepEqual(events.map(event => event.status), ["denied", "denied", "approved", "completed"]);
  const [, , approved, completed] = events;
  assert.equal(approved.requestId, completed.requestId);
  assert.deepEqual(approved.variables, expected.variables);
  assert.equal(completed.scriptSha256, config.scriptSha256);
  assert.equal(completed.exitCode, 42);
});
