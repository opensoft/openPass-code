import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir, userInfo } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { setTimeout } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { connectSshSession, loadSshSession } from "../../src/developer/ssh-session.ts";
import { reservePort } from "../fixtures/oidc.ts";

test("SSH refuses unattended input before reading a profile", () => {
  const entry = fileURLToPath(new URL("../../src/developer/ssh-cli.ts", import.meta.url));
  const result = spawnSync(process.execPath, [entry, "unused-profile"], {
    input: "CONNECT\n", encoding: "utf8", timeout: 5000,
  });
  assert.ifError(result.error);
  assert.equal(result.status, 1);
  assert.equal(result.stdout, "");
  assert.match(result.stderr, /requires an attended terminal/);
});

test("standalone SSH requires approval, pins the server and uses only the selected agent identity", {
  skip: process.platform !== "linux" || process.env.OPENPASS_TEST_SSH_LOOPBACK !== "1", timeout: 45_000,
}, async t => {
  const directory = mkdtempSync(join(tmpdir(), "openpass-ssh-test-"));
  const agentDirectory = join(directory, "private agent %d");
  mkdirSync(agentDirectory, { mode: 0o700 });
  const agentSocket = join(agentDirectory, "agent.sock");
  const agent = spawn("/usr/bin/ssh-agent", ["-D", "-a", agentSocket], { stdio: "ignore" });
  const agentDone = exited(agent);
  let server: ReturnType<typeof spawn> | undefined;
  let serverDone: Promise<void> | undefined;
  t.after(async () => {
    agent.kill();
    server?.kill();
    await Promise.all([agentDone, serverDone]);
    rmSync(directory, { recursive: true, force: true });
  });

  function exited(process: ReturnType<typeof spawn>) {
    return new Promise<void>(resolve => {
      process.once("error", () => resolve());
      process.once("exit", () => resolve());
    });
  }
  function command(bin: string, args: string[]) {
    const result = spawnSync("/usr/bin/" + bin, args, {
      env: { LC_ALL: "C", SSH_AUTH_SOCK: agentSocket }, encoding: "utf8", timeout: 5000,
    });
    assert.ifError(result.error);
    assert.equal(result.status, 0, result.stderr);
    return result.stdout.trim();
  }
  async function untilReady(ready: () => boolean, description: string) {
    for (let attempt = 0; attempt < 100; attempt++) {
      if (ready()) return;
      await setTimeout(25);
    }
    assert.fail(description);
  }
  function key(name: string) {
    const file = join(directory, name);
    command("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", file]);
    const pub = readFileSync(file + ".pub", "utf8").trim().split(" ").slice(0, 2).join(" ");
    return { file, pub };
  }

  const selected = key("selected");
  const second = key("second");
  const host = key("host");
  await untilReady(() => existsSync(agentSocket), "The private test agent did not start");
  command("ssh-add", [selected.file, second.file]);
  const authorized = join(directory, "authorized_keys");
  writeFileSync(authorized, selected.pub + "\n" + second.pub + "\n", { mode: 0o600 });
  const marker = join(directory, "sessions");
  const login = join(directory, "login.sh");
  writeFileSync(login, 'test -z "${SSH_AUTH_SOCK:-}" || exit 1\nprintf "fixture session\\n" >> "$1"\n', { mode: 0o600 });
  const port = await reservePort();
  const user = userInfo().username;
  const serverConfig = join(directory, "sshd.conf");
  writeFileSync(serverConfig, [
    "ListenAddress 127.0.0.1",
    "Port " + port,
    "HostKey " + host.file,
    "PidFile " + join(directory, "sshd.pid"),
    "AuthorizedKeysFile " + authorized,
    "AuthenticationMethods publickey",
    "AllowUsers " + user,
    "PermitRootLogin no",
    "PasswordAuthentication no",
    "KbdInteractiveAuthentication no",
    "UsePAM yes",
    "StrictModes no",
    "LogLevel VERBOSE",
    "ForceCommand /bin/sh " + login + " " + marker,
  ].join("\n") + "\n", { mode: 0o600 });
  server = spawn("/usr/bin/sudo", ["-n", "/usr/sbin/sshd", "-D", "-e", "-f", serverConfig], {
    stdio: ["ignore", "ignore", "pipe"],
  });
  serverDone = exited(server);
  let serverLog = "";
  server.stderr?.on("data", chunk => { serverLog = (serverLog + String(chunk)).slice(-8192); });
  await untilReady(() => serverLog.includes("Server listening on 127.0.0.1 port " + port), "The disposable OpenSSH server did not listen");

  const profilePath = join(directory, "profile.json");
  const auditFile = join(directory, "audit.jsonl");
  const profile = { host: "127.0.0.1", port, user, agentSocket, publicKey: selected.pub, hostKey: host.pub, auditFile };
  function makeProfile(changes = {}) {
    writeFileSync(profilePath, JSON.stringify({ ...profile, ...changes }), { mode: 0o600 });
    return loadSshSession(profilePath);
  }

  assert.throws(() => makeProfile({ host: "somebody@127.0.0.1" }), /valid SSH host/);
  assert.throws(() => makeProfile({ port: 0 }), /valid SSH host/);
  await assert.rejects(connectSshSession(makeProfile(), async () => false), /canceled/);
  assert.equal(existsSync(marker), false);
  assert.equal(await connectSshSession(makeProfile({ hostKey: second.pub }), async () => true), 255);
  assert.equal(existsSync(marker), false);
  assert.doesNotMatch(serverLog, /Accepted publickey/);

  const reviewed = makeProfile();
  assert.equal(await connectSshSession(reviewed, async scope => {
    assert.deepEqual(scope, {
      callerUid: process.getuid?.(), host: profile.host, port, user,
      identityFingerprint: reviewed.identity.fingerprint, hostFingerprint: reviewed.server.fingerprint,
    });
    return true;
  }), 0);
  assert.equal(readFileSync(marker, "utf8"), "fixture session\n");
  await untilReady(() => serverLog.split("\n").some(line =>
    line.includes("Accepted publickey for " + user) && line.includes(reviewed.identity.fingerprint)),
  "The server did not report authentication with the reviewed key");

  command("ssh-add", ["-d", selected.file + ".pub"]);
  assert.equal(command("ssh-add", ["-l"]).split("\n").length, 1, "The other server-authorized agent key remains loaded");
  assert.equal(await connectSshSession(reviewed, async () => true), 255);
  assert.equal(readFileSync(marker, "utf8"), "fixture session\n");

  const audit = readFileSync(auditFile, "utf8");
  for (const value of [selected.pub, second.pub, host.pub, "fixture session", agentSocket]) assert.ok(!audit.includes(value));
  const events = audit.trim().split("\n").map(line => JSON.parse(line));
  assert.deepEqual(events.map(event => event.outcome), ["denied", "approved", "failed", "approved", "exited", "approved", "failed"]);
  for (const i of [1, 3, 5]) assert.equal(events[i].requestId, events[i + 1].requestId);
  assert.deepEqual([events[2].exitCode, events[4].exitCode, events[6].exitCode], [255, 0, 255]);
  assert.equal(events[4].hostFingerprint, reviewed.server.fingerprint);
  assert.equal(events[4].identityFingerprint, reviewed.identity.fingerprint);
  assert.equal(statSync(auditFile).mode & 0o777, 0o600);
});
