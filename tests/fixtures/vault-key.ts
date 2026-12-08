import assert from "node:assert/strict";
import type { VaultKey } from "../../src/human-vault/store.ts";

export function fixtureKeyParameters(vault: string, iv: Buffer) {
  return {
    name: "AES-GCM", iv,
    additionalData: new TextEncoder().encode(JSON.stringify(["openpass-human-vault-v1", vault, "key"])),
  };
}

export async function deriveFixtureWrappingKey(passphrase: string, salt: Buffer, usage: "decrypt" | "wrapKey") {
  const input = new TextEncoder().encode(passphrase);
  try {
    const base = await crypto.subtle.importKey("raw", input, "PBKDF2", false, ["deriveKey"]);
    return await crypto.subtle.deriveKey({
      name: "PBKDF2", hash: "SHA-256", iterations: 600_000, salt,
    }, base, { name: "AES-GCM", length: 256 }, false, [usage]);
  } finally {
    input.fill(0);
  }
}

export async function openFixtureKey(vault: string, { salt, wrapped }: VaultKey, passphrase: string): Promise<Buffer> {
  const key = await deriveFixtureWrappingKey(passphrase, Buffer.from(salt, "base64url"), "decrypt");
  const raw = await crypto.subtle.decrypt(fixtureKeyParameters(vault, Buffer.from(wrapped.iv, "base64url")),
    key, Buffer.from(wrapped.data, "base64url"));
  assert.equal(raw.byteLength, 32);
  return Buffer.from(raw);
}
