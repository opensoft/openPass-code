import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { appendFileSync, closeSync, constants, fstatSync, fsyncSync, lstatSync, mkdtempSync, openSync,
  rmSync, writeFileSync } from "node:fs";
import { isIP } from "node:net";
import { dirname, join, resolve } from "node:path";
import { configuredPath, exact, readBounded, record } from "../config/protected-file.ts";
import { ed25519PublicKey, privateAgentSocket } from "./ssh-agent.ts";

const hostName = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const userName = /^[a-z_][a-z0-9_-]{0,31}$/;
const hostAlias = "openpass-approved-host";

export class SshSessionError extends Error {}

function validHost(host: unknown): host is string {
  return typeof host === "string" && host.length <= 253 && !host.includes("%")
    && (isIP(host) !== 0 || (hostName.test(host) && !/^[0-9.]+$/.test(host)));
}

function callerUid() {
  if (process.platform !== "linux") throw new SshSessionError("This SSH profile requires Linux OpenSSH.");
  return process.getuid!();
}

export function loadSshSession(profileFile: string) {
  const uid = callerUid();
  const input = configuredPath(profileFile);
  const info = lstatSync(input);
  if (!info.isFile() || info.uid !== uid || (info.mode & 0o077) !== 0) {
    throw new SshSessionError("Choose a private operator-owned SSH profile.");
  }
  const profile = record(JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(readBounded(input))));
  exact(profile, ["host", "port", "user", "agentSocket", "publicKey", "hostKey", "auditFile"]);
  const { host, port, user } = profile;
  if (!validHost(host) || typeof port !== "number" || !Number.isInteger(port) || port < 1 || port > 65535
    || typeof user !== "string" || !userName.test(user)) {
    throw new SshSessionError("Choose a valid SSH host, port, and account.");
  }
  const identity = ed25519PublicKey(profile.publicKey);
  const server = ed25519PublicKey(profile.hostKey);
  if (!identity || !server) throw new SshSessionError("Use Ed25519 host and identity public keys without comments.");
  const auditFile = configuredPath(profile.auditFile);
  if (resolve(input) === resolve(auditFile)) throw new SshSessionError("Keep the SSH audit separate from the profile.");
  return { host, port, user, identity, server, auditFile, agentSocket: configuredPath(profile.agentSocket) };
}

type SshSession = ReturnType<typeof loadSshSession>;

function checkAgent(socket: string) {
  if (!privateAgentSocket(socket)) throw new SshSessionError("Use an operator-owned agent socket in a private directory.");
}

async function runSsh(profile: SshSession, directory: string) {
  const knownHosts = "./known_hosts";
  const publicKey = "./identity.pub";
  writeFileSync(join(directory, knownHosts), hostAlias + " " + profile.server.key + "\n", { mode: 0o600, flag: "wx" });
  writeFileSync(join(directory, publicKey), profile.identity.key + "\n", { mode: 0o600, flag: "wx" });
  const { agentSocket, user, port, host } = profile;
  const options = [
    "BatchMode=yes", "IdentitiesOnly=yes", "IdentityAgent=SSH_AUTH_SOCK", "PreferredAuthentications=publickey",
    "StrictHostKeyChecking=yes", "UpdateHostKeys=no", "GlobalKnownHostsFile=/dev/null", "HostKeyAlgorithms=ssh-ed25519",
    "HostKeyAlias=" + hostAlias, "UserKnownHostsFile=" + knownHosts,
    "ControlPath=none", "ForwardAgent=no", "ForwardX11=no", "ClearAllForwardings=yes", "EscapeChar=none",
    "ConnectTimeout=10",
  ];
  const args = ["-F", "/dev/null", "-i", publicKey, "-l", user, "-p", String(port)];
  for (const option of options) args.push("-o", option);
  const child = spawn("/usr/bin/ssh", [...args, "--", host], {
    cwd: directory,
    stdio: "inherit",
    env: { LC_ALL: "C", TERM: process.env.TERM ?? "dumb", SSH_AUTH_SOCK: agentSocket },
  });
  const [code] = await once(child, "exit") as [number | null];
  return code ?? 1;
}

export async function connectSshSession(profile: SshSession, approve: (scope: object) => Promise<boolean>) {
  const uid = callerUid();
  const { host, port, user, identity, server, agentSocket, auditFile } = profile;
  checkAgent(agentSocket);
  const scope = { callerUid: uid, host, port, user, identityFingerprint: identity.fingerprint, hostFingerprint: server.fingerprint };
  const requestId = randomUUID();
  const auditFd = openSync(auditFile,
    constants.O_WRONLY | constants.O_APPEND | constants.O_CREAT | constants.O_NOFOLLOW | constants.O_NONBLOCK, 0o600);
  try {
    const auditFileInfo = fstatSync(auditFd);
    if (!auditFileInfo.isFile() || auditFileInfo.uid !== uid || (auditFileInfo.mode & 0o077) !== 0) {
      throw new SshSessionError("Choose a private operator-owned SSH audit file.");
    }
    function audit(outcome: "approved" | "denied" | "exited" | "failed", exitCode?: number) {
      appendFileSync(auditFd, JSON.stringify({ requestId, ...scope, at: new Date().toISOString(), outcome, exitCode }) + "\n");
      fsyncSync(auditFd);
    }
    let allowed: boolean;
    try {
      allowed = await approve(scope);
    } catch (error) {
      audit("denied");
      throw error;
    }
    if (!allowed) {
      audit("denied");
      throw new SshSessionError("SSH connection canceled.");
    }
    audit("approved");

    let exitCode: number;
    try {
      checkAgent(agentSocket);
      // Relative names keep the caller's directory out of OpenSSH's token expansion.
      const directory = mkdtempSync(join(dirname(agentSocket), ".openpass-ssh-"));
      try {
        exitCode = await runSsh(profile, directory);
      } finally {
        rmSync(directory, { recursive: true, force: true });
      }
    } catch (error) {
      audit("failed");
      throw error;
    }
    audit(exitCode === 255 ? "failed" : "exited", exitCode);
    return exitCode;
  } finally {
    closeSync(auditFd);
  }
}
