import { ID_PATTERN, UUID_PATTERN } from "../api/http.ts";
import { createGitHubWorkloadVerifier } from "../auth/github-workload.ts";
import type { GitHubWorkloadPins } from "../auth/github-workload.ts";
import { signStagingJwt } from "./key-signing.ts";
import type { StagingSigningKey } from "./key-signing.ts";
import { QA_TRUST, STAGING_DESTINATION, STAGING_OPERATION } from "./profile.ts";
import type { StagingBinding } from "./profile.ts";

export function createStagingWalletSigner(
  pins: GitHubWorkloadPins, getCurrentBinding: () => Promise<(StagingBinding & { assignmentId: string }) | null>,
  key: StagingSigningKey, clock = Date.now, verify?: ReturnType<typeof createGitHubWorkloadVerifier>, trust = QA_TRUST,
) {
  const verifyWorkload = verify ?? createGitHubWorkloadVerifier(pins, trust.signerAudience, clock, undefined, trust);
  return async (token: string, request: Record<string, unknown>) => {
    const workloadExpiresAt = await verifyWorkload(token);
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
      iss: binding.walletRef, sub: binding.holderRef, aud: trust.brokerAudience, iat, exp,
      tenant_id: binding.tenantId, composition_id: binding.compositionId, wallet_ref: binding.walletRef,
      grant_id, request_id, item_id, operation, destination: STAGING_DESTINATION,
    });
  };
}
