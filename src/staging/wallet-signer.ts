import { ID_PATTERN, UUID_PATTERN } from "../api/http.ts";
import { createGitHubWorkloadVerifier } from "../auth/github-workload.ts";
import type { GitHubWorkloadPins } from "../auth/github-workload.ts";
import { signStagingJwt } from "./key-signing.ts";
import type { StagingSigningKey } from "./key-signing.ts";
import { BROKER_AUDIENCE, SIGNER_AUDIENCE, STAGING_DESTINATION, STAGING_OPERATION } from "./profile.ts";
import type { StagingBinding } from "./profile.ts";

export function createStagingWalletSigner(
  pins: GitHubWorkloadPins, getCurrentBinding: () => Promise<(StagingBinding & { assignmentId: string }) | null>,
  key: StagingSigningKey, clock = Date.now, verify = createGitHubWorkloadVerifier(pins, SIGNER_AUDIENCE, clock),
) {
  return async (token: string, request: Record<string, unknown>) => {
    const workloadExpiresAt = await verify(token);
    const binding = await getCurrentBinding();
    const now = clock();
    const { request_id, item_id, grant_id, operation } = request;
    if (!binding || Object.keys(request).length !== 4 || typeof request_id !== "string" || !UUID_PATTERN.test(request_id)
      || item_id !== binding.itemId || !ID_PATTERN.test(binding.itemId)
      || grant_id !== binding.assignmentId || !ID_PATTERN.test(binding.assignmentId)
      || operation !== STAGING_OPERATION || !Number.isSafeInteger(now) || now < 0
      || !Number.isSafeInteger(workloadExpiresAt)) throw new Error("Wallet proof request denied");
    const iat = Math.floor(now / 1000);
    const exp = Math.min(iat + 60, Math.floor(workloadExpiresAt / 1000));
    if (exp * 1000 <= now) throw new Error("Wallet proof request expired");
    return signStagingJwt(key, {
      iss: binding.walletRef, sub: binding.holderRef, aud: BROKER_AUDIENCE, iat, exp,
      tenant_id: binding.tenantId, composition_id: binding.compositionId, wallet_ref: binding.walletRef,
      grant_id, request_id, item_id, operation, destination: STAGING_DESTINATION,
    });
  };
}
