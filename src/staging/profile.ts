export const STAGING_OPERATION = "github-repository-metadata-read";
export const STAGING_DESTINATION = "https://api.github.com/repos/opensoft/openPass-spec";
export const STAGING_GRANT_ISSUER = "urn:openwallet:opensoft:openpass:qa:grant-issuer:v1";
export const STAGING_ENVIRONMENT = "openpass-phase2-qa";
export const BROKER_AUDIENCE = "urn:openpass:opensoft:qa:github-actions";
export const SIGNER_AUDIENCE = "urn:openpass:opensoft:qa:wallet-signer";
export const SNAPSHOT_AGE_MS = 25_000;
export const SNAPSHOT_TYPE = "openpass-grant-snapshot+jwt";

export interface StagingBinding {
  tenantId: string;
  holderRef: string;
  walletRef: string;
  compositionId: string;
  itemId: string;
}
