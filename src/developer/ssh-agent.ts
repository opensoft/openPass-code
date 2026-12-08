import { createHash } from "node:crypto";
import { lstatSync } from "node:fs";
import { dirname } from "node:path";

const ed25519Prefix = Buffer.from("0000000b7373682d6564323535313900000020", "hex");

export function ed25519PublicKey(value: unknown) {
  if (typeof value !== "string") return null;
  const match = /^ssh-ed25519 ([A-Za-z0-9+/]{68})$/.exec(value);
  if (!match) return null;
  const blob = Buffer.from(match[1]!, "base64");
  if (!blob.subarray(0, ed25519Prefix.length).equals(ed25519Prefix)) return null;
  const fingerprint = "SHA256:" + createHash("sha256").update(blob).digest("base64").replace(/=+$/, "");
  return { key: value, fingerprint };
}

export function privateAgentSocket(path: string) {
  const uid = process.getuid?.();
  const directory = lstatSync(dirname(path), { throwIfNoEntry: false });
  const socket = lstatSync(path, { throwIfNoEntry: false });
  return uid !== undefined && directory?.isDirectory() && directory.uid === uid && (directory.mode & 0o077) === 0
    && socket?.isSocket() && socket.uid === uid;
}
