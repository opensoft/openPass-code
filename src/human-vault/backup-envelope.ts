import { constants, createCipheriv, createDecipheriv, createHash, privateDecrypt, publicEncrypt, randomBytes } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { createReadStream } from "node:fs";
import { open } from "node:fs/promises";
import type { FileHandle } from "node:fs/promises";

const magic = Buffer.from("openpass-vault-backup-v1\n", "ascii");
const nonceLength = 12;
const tagLength = 16;
const wrappedOffset = magic.length + 2 + nonceLength;
const maxSnapshotBytes = 64 * 1024 ** 3 - 32;
const oaep = { padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256" } as const;

export class BackupFormatError extends Error {}

export function requireRecoveryKey(key: KeyObject, type: "public" | "private") {
  const bits = key.asymmetricKeyDetails?.modulusLength;
  if (key.type !== type || key.asymmetricKeyType !== "rsa" || !bits || bits < 3072 || bits > 4096) {
    throw new BackupFormatError("Use a 3072- to 4096-bit RSA recovery key of the required type.");
  }
  return bits;
}

function newHeader(wrapped: Buffer, nonce: Buffer) {
  const length = Buffer.alloc(2);
  length.writeUInt16BE(wrapped.length);
  return Buffer.concat([magic, length, nonce, wrapped]);
}

async function readExactly(input: FileHandle, length: number, position: number) {
  const value = Buffer.alloc(length);
  let total = 0;
  while (total < length) {
    const { bytesRead } = await input.read(value, total, length - total, position + total);
    if (!bytesRead) throw new BackupFormatError("The backup is truncated.");
    total += bytesRead;
  }
  return value;
}

export async function sealBackup(snapshot: string, target: string, recipient: KeyObject) {
  requireRecoveryKey(recipient, "public");
  const key = randomBytes(32);
  const nonce = randomBytes(nonceLength);
  const digest = createHash("sha256");
  try {
    const header = newHeader(publicEncrypt({ key: recipient, ...oaep }, key), nonce);
    const cipher = createCipheriv("aes-256-gcm", key, nonce, { authTagLength: tagLength });
    cipher.setAAD(header);
    const output = await open(target, "wx", 0o600);
    try {
      async function write(bytes: Buffer) {
        digest.update(bytes);
        await output.writeFile(bytes);
      }

      await write(header);
      let total = 0;
      for await (const chunk of createReadStream(snapshot)) {
        total += chunk.length;
        if (total > maxSnapshotBytes) throw new BackupFormatError("The vault snapshot exceeds the backup size limit.");
        await write(cipher.update(chunk));
      }
      await write(cipher.final());
      await write(cipher.getAuthTag());
      await output.sync();
    } finally {
      await output.close();
    }
    return digest.digest("hex");
  } finally {
    key.fill(0);
  }
}

export function isBackupDigest(value: unknown): value is string {
  return typeof value === "string" && /^[0-9a-f]{64}$/.test(value);
}

export function requireBackupDigest(digest: string) {
  if (!isBackupDigest(digest)) {
    throw new BackupFormatError("Supply the lowercase SHA-256 from the protected backup receipt.");
  }
}

async function headerFor(input: FileHandle, size: number, wrappedKeyLength: number) {
  const prefix = await readExactly(input, wrappedOffset, 0);
  const length = prefix.readUInt16BE(magic.length);
  const ciphertextLength = size - wrappedOffset - length - tagLength;
  if (!prefix.subarray(0, magic.length).equals(magic) || length !== wrappedKeyLength ||
      ciphertextLength <= 0 || ciphertextLength > maxSnapshotBytes) {
    throw new BackupFormatError("The backup format or recovery key does not match.");
  }
  const wrapped = await readExactly(input, length, wrappedOffset);
  const nonce = prefix.subarray(magic.length + 2);
  return { wrapped, nonce, header: Buffer.concat([prefix, wrapped]), ciphertextLength };
}

export async function unsealBackup(source: string, staging: string, recipient: KeyObject, expectedDigest: string) {
  const bits = requireRecoveryKey(recipient, "private");
  requireBackupDigest(expectedDigest);
  const input = await open(source, "r");
  try {
    const stat = await input.stat();
    if (!stat.isFile()) throw new BackupFormatError("Choose a regular backup file.");
    const { wrapped, nonce, header, ciphertextLength } = await headerFor(input, stat.size, Math.ceil(bits / 8));
    const tag = await readExactly(input, tagLength, stat.size - tagLength);
    const key = privateDecrypt({ key: recipient, ...oaep }, wrapped);
    try {
      if (key.length !== 32) throw new BackupFormatError("The backup contains an invalid encryption key.");
      const decipher = createDecipheriv("aes-256-gcm", key, nonce, { authTagLength: tagLength });
      decipher.setAAD(header);
      decipher.setAuthTag(tag);
      const digest = createHash("sha256").update(header);
      const output = await open(staging, "wx", 0o600);
      try {
        const ciphertext = input.createReadStream({ start: header.length, end: stat.size - tagLength - 1, autoClose: false });
        let actual = 0;
        for await (const chunk of ciphertext) {
          actual += chunk.length;
          digest.update(chunk);
          await output.writeFile(decipher.update(chunk));
        }
        if (actual !== ciphertextLength || digest.update(tag).digest("hex") !== expectedDigest) {
          throw new BackupFormatError("The backup does not match the protected receipt.");
        }
        await output.writeFile(decipher.final());
      } finally {
        await output.close();
      }
    } finally {
      key.fill(0);
    }
  } finally {
    await input.close();
  }
}
