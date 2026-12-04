import { spawnSync } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { appendFileSync, closeSync, constants, fstatSync, fsyncSync, lstatSync, openSync, realpathSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { configuredPath, exact, readBounded, record } from "../config/protected-file.ts";

const gitObjectId = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/;
const sshEd25519Prefix = Buffer.from("0000000b7373682d6564323535313900000020", "hex");

export class GitSigningError extends Error {}

function jsonFile(path: string) {
  const file = configuredPath(path);
  if (!lstatSync(file).isFile()) throw new GitSigningError("Choose a regular JSON file.");
  return record(JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(readBounded(file))));
}

function signingKey(value: unknown) {
  if (typeof value !== "string") throw new GitSigningError("Expected a public key.");
  const key = /^ssh-ed25519 ([A-Za-z0-9+/]{68})$/.exec(value);
  if (!key) throw new GitSigningError("Use an Ed25519 public key without a comment.");
  const blob = Buffer.from(key[1]!, "base64");
  if (blob.length !== sshEd25519Prefix.length + 32 || !blob.subarray(0, sshEd25519Prefix.length).equals(sshEd25519Prefix)) {
    throw new GitSigningError("Invalid Ed25519 public key.");
  }
  const fingerprint = "SHA256:" + createHash("sha256").update(blob).digest("base64").replace(/=+$/, "");
  return { key: value, fingerprint };
}

export function loadGitSigning(profileFile: string, requestFile: string) {
  const profile = jsonFile(profileFile);
  exact(profile, ["repository", "git", "sshKeygen", "agentSocket", "publicKey", "authorName", "authorEmail", "auditFile"]);
  const request = jsonFile(requestFile);
  exact(request, ["tree", "parent", "message"]);
  const { tree, parent, message } = request;
  const { authorName, authorEmail } = profile;
  if (typeof tree !== "string" || !gitObjectId.test(tree) ||
      (parent !== null && (typeof parent !== "string" || !gitObjectId.test(parent) || parent.length !== tree.length)) ||
      typeof message !== "string" || !message.trim() || !message.isWellFormed() || /[\0\r]/.test(message) ||
      Buffer.byteLength(message) > 4096) throw new GitSigningError("Invalid commit request.");
  if (typeof authorName !== "string" || !authorName.trim() || authorName.length > 120 || /[<>\p{Cc}]/u.test(authorName) ||
      typeof authorEmail !== "string" || authorEmail.length > 254 || !/^[^@<>\s\p{Cc}]+@[^@<>\s\p{Cc}]+$/u.test(authorEmail)) {
    throw new GitSigningError("Specify a valid Git signing identity.");
  }

  const auditFile = configuredPath(profile.auditFile);
  if ([profileFile, requestFile].some(file => resolve(file) === resolve(auditFile))) {
    throw new GitSigningError("Keep the audit separate from the input files.");
  }
  return {
    repository: configuredPath(profile.repository), git: configuredPath(profile.git),
    sshKeygen: configuredPath(profile.sshKeygen), agentSocket: configuredPath(profile.agentSocket),
    auditFile, authorName, authorEmail,
    ...signingKey(profile.publicKey), tree, parent, message: message.endsWith("\n") ? message : message + "\n",
  };
}

type CommitSigning = ReturnType<typeof loadGitSigning>;

function validateAgent(path: string) {
  const uid = process.getuid?.();
  const directory = lstatSync(dirname(path));
  const socket = lstatSync(path);
  if (uid === undefined || !directory.isDirectory() || directory.uid !== uid || (directory.mode & 0o077) !== 0 ||
      !socket.isSocket() || socket.uid !== uid) throw new GitSigningError("Use an operator-owned agent socket in a private directory.");
}

function runGit(profile: CommitSigning, args: string[], message?: string) {
  const result = spawnSync(profile.git, ["-C", profile.repository, ...args], {
    env: {
      GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null", GIT_NO_REPLACE_OBJECTS: "1",
      GIT_NO_LAZY_FETCH: "1", LC_ALL: "C", SSH_AUTH_SOCK: profile.agentSocket,
      GIT_AUTHOR_NAME: profile.authorName, GIT_AUTHOR_EMAIL: profile.authorEmail,
      GIT_COMMITTER_NAME: profile.authorName, GIT_COMMITTER_EMAIL: profile.authorEmail,
    },
    input: message, encoding: "utf8", timeout: 8000, maxBuffer: 8192, stdio: ["pipe", "pipe", "pipe"],
  });
  if (result.status !== 0) throw new GitSigningError("Git could not complete the requested operation with the configured agent.");
  return result.stdout.replace(/\n$/, "");
}

function validRepository(profile: CommitSigning) {
  const root = runGit(profile, ["rev-parse", "--show-toplevel"]);
  if (root !== realpathSync(profile.repository) || runGit(profile, ["cat-file", "-t", profile.tree]) !== "tree" ||
      (profile.parent && runGit(profile, ["cat-file", "-t", profile.parent]) !== "commit")) {
    throw new GitSigningError("The request must identify a tree and optional parent from the configured repository.");
  }
}

export async function signGitCommit(profile: CommitSigning, approve: (scope: object) => Promise<boolean>) {
  if (process.platform !== "linux") throw new GitSigningError("This signing profile requires a Linux OpenSSH agent.");
  validateAgent(profile.agentSocket);
  validRepository(profile);
  const { repository, tree, parent, message, fingerprint, authorName, authorEmail } = profile;
  const requestId = randomUUID();
  const scope = { repository, tree, parent, fingerprint, authorName, authorEmail };
  const auditFields = { requestId, ...scope, messageSha256: createHash("sha256").update(message).digest("hex") };
  const auditFd = openSync(profile.auditFile,
    constants.O_WRONLY | constants.O_APPEND | constants.O_CREAT | constants.O_NOFOLLOW | constants.O_NONBLOCK, 0o600);
  try {
    const auditFile = fstatSync(auditFd);
    if (!auditFile.isFile() || auditFile.uid !== process.getuid?.() || (auditFile.mode & 0o077) !== 0) {
      throw new GitSigningError("Choose a private operator-owned audit file.");
    }
    function audit(outcome: "denied" | "approved" | "failed" | "signed", commit?: string) {
      appendFileSync(auditFd, JSON.stringify({ ...auditFields, at: new Date().toISOString(), outcome, ...(commit && { commit }) }) + "\n");
      fsyncSync(auditFd);
    }
    let approved: boolean;
    try {
      approved = await approve({ ...scope, message });
    } catch (error) {
      audit("denied");
      throw error;
    }
    if (!approved) {
      audit("denied");
      throw new GitSigningError("Commit signing canceled.");
    }
    audit("approved");
    let commit: string;
    try {
      validateAgent(profile.agentSocket);
      commit = runGit(profile, [
        "-c", "gpg.format=ssh", "-c", "gpg.ssh.program=" + profile.sshKeygen,
        "-c", "user.signingKey=key::" + profile.key, "-c", "i18n.commitEncoding=UTF-8",
        "commit-tree", tree, ...(parent ? ["-p", parent] : []), "-S", "-F", "-",
      ], message);
      if (!gitObjectId.test(commit) || commit.length !== tree.length) throw new GitSigningError("Git returned an invalid commit ID.");
    } catch (error) {
      audit("failed");
      throw error;
    }
    audit("signed", commit);
    return commit;
  } finally {
    closeSync(auditFd);
  }
}
