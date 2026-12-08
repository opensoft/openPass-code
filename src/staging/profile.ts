export const STAGING_OPERATION = "github-repository-metadata-read";
export const STAGING_DESTINATION = "https://api.github.com/repos/opensoft/openPass-spec";
export const STAGING_GRANT_ISSUER = "urn:openwallet:opensoft:openpass:qa:grant-issuer:v1";
export const STAGING_ENVIRONMENT = "openpass-phase2-qa";
export const BROKER_AUDIENCE = "urn:openpass:opensoft:qa:github-actions";
export const SIGNER_AUDIENCE = "urn:openpass:opensoft:qa:wallet-signer";
export const SNAPSHOT_AGE_MS = 25_000;
export const SNAPSHOT_TYPE = "openpass-grant-snapshot+jwt";

export interface MetadataTrustProfile {
  readonly environment: string;
  readonly grantIssuer: string;
  readonly brokerAudience: string;
  readonly signerAudience: string;
  readonly workflowRef: string;
  readonly workloadSubject?: string;
  readonly repositoryPrivate: boolean;
}

export const QA_TRUST: MetadataTrustProfile = Object.freeze({
  environment: STAGING_ENVIRONMENT,
  repositoryPrivate: true,
  grantIssuer: STAGING_GRANT_ISSUER,
  brokerAudience: BROKER_AUDIENCE,
  signerAudience: SIGNER_AUDIENCE,
  workflowRef: "opensoft/openPass-code/.github/workflows/phase2-staging.yml@refs/heads/main",
});

export const PILOT_TRUST: MetadataTrustProfile = Object.freeze({
  environment: "openpass-phase3-pilot",
  repositoryPrivate: false,
  grantIssuer: "urn:openwallet:opensoft:openpass:pilot:grant-issuer:v1",
  brokerAudience: "urn:openpass:opensoft:pilot:github-actions",
  signerAudience: "urn:openpass:opensoft:pilot:wallet-signer",
  workflowRef: "opensoft/openPass-code/.github/workflows/phase3-pilot.yml@refs/heads/main",
  workloadSubject: "repo:opensoft@638385/openPass-code@1464967780:environment:openpass-phase3-pilot",
});

export interface StagingBinding {
  tenantId: string;
  holderRef: string;
  walletRef: string;
  compositionId: string;
  itemId: string;
}
