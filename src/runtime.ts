import { open } from "node:fs/promises";
import { createSecureContext } from "node:tls";
import type { JWTVerifyGetKey } from "jose";
import { createGitHubWorkloadVerifier, GITHUB_WORKLOAD_ISSUER } from "./auth/github-workload.ts";
import { createIdentityVerifier } from "./auth/index.ts";
import type { GrantResolver, IdentityConfig } from "./auth/index.ts";
import { createGitHubRepositoryConnector } from "./connector/github-repository.ts";
import { configurationLimit, configuredPath, exact, readBounded, record, string } from "./config/protected-file.ts";
import { createStatusConnector } from "./connector/status.ts";
import { createKeyVaultCustody } from "./custody/key-vault.ts";
import type { KeyVaultConfig } from "./custody/key-vault.ts";
import type { OpenPassOptions } from "./server.ts";
import { PILOT_TRUST, QA_TRUST, STAGING_OPERATION } from "./staging/profile.ts";
import { createSnapshotFeedReader } from "./staging/snapshot-feed.ts";
import { signedSnapshotResolver } from "./staging/snapshot.ts";

type VaultClients = Parameters<typeof createKeyVaultCustody>[1];

const grantSnapshotMaxAgeMs = 30_000;

// The protected grant snapshot is replaced atomically by its issuer adapter.
// Re-read it on every resolution and verify its signed record before admission.
async function readGrantFile(path: string, signal: AbortSignal): Promise<string> {
  signal.throwIfAborted();
  const file = await open(path, "r");
  try {
    const bytes = Buffer.alloc(configurationLimit + 1);
    let used = 0;
    while (used < bytes.length) {
      signal.throwIfAborted();
      const { bytesRead } = await file.read(bytes, used, bytes.length - used, null);
      if (bytesRead === 0) break;
      used += bytesRead;
    }
    signal.throwIfAborted();
    if (used > configurationLimit) throw new Error("Grant source exceeds limit");
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes.subarray(0, used));
  } finally {
    await file.close();
  }
}

function grantResolver(path: string, clock: () => number): GrantResolver {
  return async (reference, signal) => {
    const snapshot = record(JSON.parse(await readGrantFile(path, signal)));
    exact(snapshot, ["publishedAt", "grants"]);
    const publishedAt = snapshot.publishedAt;
    const now = clock();
    if (typeof publishedAt !== "number" || !Number.isSafeInteger(publishedAt) || publishedAt < 0
      || publishedAt > now || now - publishedAt >= grantSnapshotMaxAgeMs) {
      throw new Error("Grant source is outside its freshness window");
    }
    const grants = record(snapshot.grants);
    if (!Object.hasOwn(grants, reference)) return null;
    const value = grants[reference];
    if (typeof value !== "string" || !value || value.length > 16384) throw new Error("Invalid grant source record");
    return { assertion: value, eligibilityExpiresAt: publishedAt + grantSnapshotMaxAgeMs };
  };
}

export function loadRuntimeOptions(
  configPath: string, dbPath: string, overrides?: {
    vaultClients?: VaultClients;
    oidcFetch?: typeof fetch;
    clock?: () => number;
    stagingWorkloadKey?: JWTVerifyGetKey;
    stagingUpstreamFetch?: typeof fetch;
  },
): OpenPassOptions {
  try {
    const config = record(JSON.parse(readBounded(configuredPath(configPath)).toString("utf8")));
    const { upstreamCaFile, enrollmentSecretName, staging, pilot, grantsFile, ...required } = config;
    exact(required, ["operatorOrigin", "tlsCertFile", "tlsKeyFile", "identity", "oidc", "keyVault", "upstreamOrigin"]);
    const identityConfig = record(config.identity);
    exact(identityConfig, ["tenantId", "environment", "operatorIssuer", "operatorSubject", "operatorAudience", "operatorRole",
      "workloadIssuer", "workloadSubject", "brokerAudience", "grantIssuer", "holderRef", "walletRef", "compositionId",
      "operatorJwks", "workloadJwks", "grantJwks", "walletJwks"]);
    const oidc = record(config.oidc);
    exact(oidc, ["issuer", "clientId", "authorizationEndpoint", "tokenEndpoint"]);
    if (oidc.issuer !== identityConfig.operatorIssuer || oidc.clientId !== identityConfig.operatorAudience) {
      throw new TypeError("OIDC and operator enrollment differ");
    }
    const tls = { cert: readBounded(configuredPath(config.tlsCertFile)), key: readBounded(configuredPath(config.tlsKeyFile)) };
    createSecureContext(tls);
    const upstreamTrust = upstreamCaFile === undefined ? undefined : { ca: readBounded(configuredPath(upstreamCaFile)) };
    if (enrollmentSecretName !== undefined
      && (typeof enrollmentSecretName !== "string" || !/^[a-z0-9][a-z0-9-]{0,126}$/.test(enrollmentSecretName))) {
      throw new TypeError("Expected a canonical Key Vault secret name");
    }
    const clock = overrides?.clock ?? Date.now;
    const ids = identityConfig as unknown as IdentityConfig;
    const upstream = string(config.upstreamOrigin);
    let identity: Pick<OpenPassOptions, "identity" | "identityForStore">;
    let connector: OpenPassOptions["connector"];
    if (staging !== undefined && pilot !== undefined) throw new TypeError("Select one metadata profile");
    const metadata = pilot === undefined ? staging : pilot;
    if (metadata !== undefined) {
      const trust = pilot === undefined ? QA_TRUST : PILOT_TRUST;
      if (trust === PILOT_TRUST) {
        configuredPath(dbPath);
        if (enrollmentSecretName === undefined) throw new TypeError("Pilot requires one dedicated custody secret");
      }
      const pins = record(metadata);
      const { snapshotFeed, ...expectedPins } = pins;
      exact(expectedPins, ["workflowSha", "executionSha"]);
      if (ids.workloadIssuer !== GITHUB_WORKLOAD_ISSUER || ids.brokerAudience !== trust.brokerAudience
        || ids.environment !== trust.environment || ids.grantIssuer !== trust.grantIssuer
        || upstream !== "https://api.github.com" || upstreamTrust
        || !Array.isArray(ids.workloadJwks?.keys) || ids.workloadJwks.keys.length !== 0) {
        throw new TypeError("Invalid metadata profile");
      }
      const stagingWorkload = createGitHubWorkloadVerifier({
        subject: ids.workloadSubject, workflowSha: string(pins.workflowSha), executionSha: string(pins.executionSha),
      }, trust.brokerAudience, clock, overrides?.stagingWorkloadKey, trust);
      let readSnapshot: (signal: AbortSignal) => Promise<string>;
      if (snapshotFeed === undefined) {
        if (trust === PILOT_TRUST) throw new TypeError("Pilot requires a private snapshot feed");
        const path = configuredPath(grantsFile);
        readSnapshot = signal => readGrantFile(path, signal);
      } else {
        if (grantsFile !== undefined) throw new TypeError("Select one staging grant source");
        readSnapshot = createSnapshotFeedReader(snapshotFeed);
      }
      identity = { identityForStore: db => createIdentityVerifier(ids,
        signedSnapshotResolver(db, ids, readSnapshot, clock, trust), clock,
        { operation: STAGING_OPERATION, stagingWorkload }) };
      connector = createGitHubRepositoryConnector(overrides?.stagingUpstreamFetch);
    } else {
      identity = { identity: createIdentityVerifier(ids, grantResolver(configuredPath(grantsFile), clock), clock) };
      connector = createStatusConnector(upstream, upstreamTrust);
    }
    return {
      enrollmentSecretName,
      dbPath, operatorOrigin: string(config.operatorOrigin), tls, clock,
      ...identity,
      connector,
      observeAgentUse: metadata === undefined ? undefined : evidence => {
        console.info("openPass agent use", JSON.stringify(evidence));
      },
      custody: createKeyVaultCustody(record(config.keyVault) as unknown as KeyVaultConfig, overrides?.vaultClients),
      oidc: { issuer: string(oidc.issuer), clientId: string(oidc.clientId),
        authorizationEndpoint: string(oidc.authorizationEndpoint), tokenEndpoint: string(oidc.tokenEndpoint) },
      oidcFetch: overrides?.oidcFetch,
    };
  } catch {
    throw new TypeError("Invalid openPass runtime configuration");
  }
}
