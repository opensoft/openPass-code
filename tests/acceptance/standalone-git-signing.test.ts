import assert from "node:assert/strict";
import { once } from "node:events";
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { loadGitSigning, signGitCommit } from "../../src/developer/git-signing.ts";

test("Git signing refuses unattended input before opening a profile", () => {
  const entry = fileURLToPath(new URL("../../src/developer/git-sign-cli.ts", import.meta.url));
  const result = spawnSync(process.execPath, [entry, "unused-profile", "unused-request"],
    { input: "SIGN\n", encoding: "utf8", timeout: 5000 });
  assert.ifError(result.error);
  assert.equal(result.status, 1);
  assert.equal(result.stdout, "");
  assert.match(result.stderr, /requires an attended terminal/);
});

test("standalone Git signing binds approval to an exact tree and agent key", {
  skip: process.platform !== "linux", timeout: 20_000,
}, async t => {
  const directory = mkdtempSync(join(tmpdir(), "openpass-git-"));
  const agentSocket = join(directory, "agent.sock");
  const agent = spawn("/usr/bin/ssh-agent", ["-D", "-a", agentSocket], { stdio: "ignore" });
  const exited = new Promise<void>(resolve => {
    agent.once("error", () => resolve());
    agent.once("exit", () => resolve());
  });
  t.after(async () => {
    agent.kill();
    await exited;
    rmSync(directory, { recursive: true, force: true });
  });
  await once(agent, "spawn");
  const repository = join(directory, "repo");
  const publicFile = join(directory, "approved");
  const unrelated = join(directory, "unrelated");
  const requestFile = join(directory, "request.json");
  const profileFile = join(directory, "profile.json");
  const auditFile = join(directory, "audit.jsonl");
  const authorName = "Fixture Operator";
  const authorEmail = "fixture@example.invalid";
  const message = "Review and sign this fixture\n";
  const env = { LC_ALL: "C", SSH_AUTH_SOCK: agentSocket, GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1",
    GIT_AUTHOR_NAME: authorName, GIT_AUTHOR_EMAIL: authorEmail, GIT_COMMITTER_NAME: authorName, GIT_COMMITTER_EMAIL: authorEmail };
  function command(bin: string, args: string[]) {
    const result = spawnSync("/usr/bin/" + bin, args, { cwd: directory, env, encoding: "utf8", timeout: 5000 });
    assert.ifError(result.error);
    assert.equal(result.status, 0, result.stderr);
    return result.stdout.trim();
  }
  const git = (...args: string[]) => command("git", ["-C", repository, ...args]);
  command("git", ["init", "-q", repository]);
  writeFileSync(join(repository, "fixture.txt"), "approved synthetic contents\n");
  git("add", "fixture.txt");
  git("commit", "-qm", "fixture base");
  const parent = git("rev-parse", "HEAD");
  const tree = git("write-tree");
  for (const file of [publicFile, unrelated]) command("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", file]);
  for (let attempt = 0; attempt < 40 && !statSync(agentSocket, { throwIfNoEntry: false }); attempt++) {
    await setTimeout(25);
  }
  command("ssh-add", [publicFile, unrelated]);
  const publicKey = readFileSync(publicFile + ".pub", "utf8").trim().split(" ").slice(0, 2).join(" ");
  const profile = { repository, git: "/usr/bin/git", sshKeygen: "/usr/bin/ssh-keygen", agentSocket,
    publicKey, authorName, authorEmail, auditFile };
  writeFileSync(profileFile, JSON.stringify(profile), { mode: 0o600 });
  writeFileSync(requestFile, JSON.stringify({ tree, parent, message }), { mode: 0o600 });
  const request = loadGitSigning(profileFile, requestFile);

  await assert.rejects(signGitCommit({ ...request, tree: parent }, async () => {
    assert.fail("A commit object cannot be approved as a tree");
  }), /tree and optional parent/);
  await assert.rejects(signGitCommit(request, async () => false), /canceled/);
  const oid = await signGitCommit(request, async scope => {
    assert.deepEqual(scope, { repository, tree, parent, message, fingerprint: request.fingerprint, authorName, authorEmail });
    writeFileSync(requestFile, JSON.stringify({ tree, parent, message: "unapproved replacement" }));
    return true;
  });
  assert.equal(git("rev-parse", "HEAD"), parent);
  assert.equal(git("show", "-s", "--format=%T %P", oid), tree + " " + parent);
  assert.equal(git("show", "-s", "--format=%s", oid), message.trim());
  const allowed = join(directory, "allowed-signers");
  writeFileSync(allowed, authorEmail + " namespaces=\"git\" " + publicKey + "\n");
  git("-c", "gpg.ssh.allowedSignersFile=" + allowed, "verify-commit", oid);

  command("ssh-add", ["-d", publicFile + ".pub"]);
  await assert.rejects(signGitCommit(request, async () => true), /configured agent/);
  assert.equal(command("ssh-add", ["-l"]).split("\n").length, 1);
  const audit = readFileSync(auditFile, "utf8");
  assert.ok(!audit.includes(message.trim()));
  assert.ok(!audit.includes("OPENSSH PRIVATE KEY"));
  const events = audit.trimEnd().split("\n").map(line => JSON.parse(line));
  assert.deepEqual(events.map(event => event.outcome), ["denied", "approved", "signed", "approved", "failed"]);
  assert.equal(events[2].requestId, events[1].requestId);
  assert.equal(events[2].commit, oid);
  assert.equal(events[2].fingerprint, request.fingerprint);
  assert.equal(statSync(auditFile).mode & 0o777, 0o600);
});
