import { verifyVaultSignature } from "./rotation.ts";
import type { RotationVerifier } from "./rotation.ts";
import type { Envelope, VaultKeyWrap } from "./store.ts";

export interface RecoveryKit extends RotationVerifier {
  capsule: Envelope;
}

export function verifyKitUpdate(vault: string, generation: number, kit: RecoveryKit | null,
  verifier: RotationVerifier, signature: string, renewal?: string): boolean {
  const payload = kit
    ? ["openpass-vault-recovery-enroll-v1", vault, generation, kit.x, kit.y, kit.capsule.iv, kit.capsule.data]
    : ["openpass-vault-recovery-retire-v1", vault, generation];
  if (renewal) payload.push("renew-phone-v1", renewal);
  return verifyVaultSignature(payload, verifier, signature);
}

export function verifyRecovery(vault: string, generation: number, next: VaultKeyWrap, kit: RecoveryKit,
  rotation: RotationVerifier, kitSignature: string, vaultSignature: string, approval?: string): boolean {
  const payload = ["openpass-vault-recovery-complete-v1", vault, generation, next.salt, next.wrapped.iv, next.wrapped.data];
  if (approval !== undefined) payload.push(approval);
  return verifyVaultSignature(payload, kit, kitSignature) && verifyVaultSignature(payload, rotation, vaultSignature);
}
