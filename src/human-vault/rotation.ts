
import { createPublicKey, verify } from "node:crypto";
import type { VaultKeyWrap } from "./store.ts";

export interface RotationVerifier {
  x: string;
  y: string;
}

export function rotationPublicKey(verifier: RotationVerifier) {
  return createPublicKey({
    key: { kty: "EC", crv: "P-256", x: verifier.x, y: verifier.y },
    format: "jwk",
  });
}

export function verifyRotation(vault: string, generation: number, next: VaultKeyWrap,
  verifier: RotationVerifier, signature: string): boolean {
  const data = Buffer.from(JSON.stringify([
    "openpass-vault-key-rotation-v1", vault, generation, next.salt, next.wrapped.iv, next.wrapped.data,
  ]));
  return verify("sha256", data, { key: rotationPublicKey(verifier), dsaEncoding: "ieee-p1363" },
    Buffer.from(signature, "base64url"));
}
