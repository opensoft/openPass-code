import { closeSync, openSync, readSync } from "node:fs";
import { open } from "node:fs/promises";
import { isAbsolute } from "node:path";
import { createSecureContext } from "node:tls";
import type { JWTVerifyGetKey } from "jose";
import { createGitHubWorkloadVerifier, GITHUB_WORKLOAD_ISSUER } from "./auth/github-workload.ts";
import { createIdentityVerifier } from "./auth/index.ts";
import type { GrantResolver, IdentityConfig } from "./auth/index.ts";
import { createGitHubRepositoryConnector } from "./connector/github-repository.ts";
import { createStatusConnector } from "./connector/status.ts";
import { createKeyVaultCustody } from "./custody/key-vault.ts";
import type { KeyVaultConfig } from "./custody/key-vault.ts";
import type { OpenPassOptions } from "./server.ts";
import { BROKER_AUDIENCE, STAGING_ENVIRONMENT, STAGING_GRANT_ISSUER, STAGING_OPERATION } from "./staging/profile.ts";
import { signedSnapshotResolver } from "./staging/snapshot.ts";

type VaultClients = Parameters<typeof createKeyVaultCustody>[1];

const configurationLimit = 65_536;
const grantSnapshotMaxAgeMs = 30_000;

function configuredPath(value: unknown): string {
  if (typeof value !== "string" || value.length > 4096 || !isAbsolute(value)) {
    throw new TypeError("Protected file path must be absolute");
  }
  return value;
}

function readBounded(path: string): Buffer {
  const fd = openSync(path, "r");
  const bytes = Buffer.alloc(configurationLimit + 1);
  try {
    let used = 0;
    while (used < bytes.length) {
      const n = readSync(fd, bytes, used, bytes.length - used, null);
      if (n === 0) return bytes.subarray(0, used);
      used += n;
    }
    throw new TypeError("Protected file exceeds limit");
  } finally {
    closeSync(fd);
  }
}

function record(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new TypeError("Invalid runtime configuration object");
  }
  return value as Record<string, unknown>;
}

function exact(record: Record<string, unknown>, keys: readonly string[]) {
  if (Object.keys(record).length !== keys.length || keys.some(key => !Object.hasOwn(record, key))) {
    throw new TypeError("Unexpected runtime configuration fields");
  }
}

function string(value: unknown): string {
  if (typeof value !== "string" || !value || value.length > 2048) {
    throw new TypeError("Invalid runtime configuration string");
  }
  return value;
}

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
    const { upstreamCaFile, enrollmentSecretName, staging, ...required } = config;
    exact(required, ["operatorOrigin", "tlsCertFile", "tlsKeyFile", "identity", "oidc", "keyVault", "upstreamOrigin", "grantsFile"]);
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
    const grantsPath = configuredPath(config.grantsFile);
    const upstream = string(config.upstreamOrigin);
    let identity: Pick<OpenPassOptions, "identity" | "identityForStore">;
    let connector: OpenPassOptions["connector"];
    if (staging !== undefined) {
      const pins = record(staging);
      exact(pins, ["workflowSha", "executionSha"]);
      if (ids.workloadIssuer !== GITHUB_WORKLOAD_ISSUER || ids.brokerAudience !== BROKER_AUDIENCE
        || ids.environment !== STAGING_ENVIRONMENT || ids.grantIssuer !== STAGING_GRANT_ISSUER
        || upstream !== "https://api.github.com" || upstreamTrust
        || !Array.isArray(ids.workloadJwks?.keys) || ids.workloadJwks.keys.length !== 0) {
        throw new TypeError("Invalid staging profile");
      }
      const stagingWorkload = createGitHubWorkloadVerifier({
        subject: ids.workloadSubject, workflowSha: string(pins.workflowSha), executionSha: string(pins.executionSha),
      }, BROKER_AUDIENCE, clock, overrides?.stagingWorkloadKey);
      identity = { identityForStore: db => createIdentityVerifier(ids,
        signedSnapshotResolver(db, ids, signal => readGrantFile(grantsPath, signal), clock), clock,
        { operation: STAGING_OPERATION, stagingWorkload }) };
      connector = createGitHubRepositoryConnector(overrides?.stagingUpstreamFetch);
    } else {
      identity = { identity: createIdentityVerifier(ids, grantResolver(grantsPath, clock), clock) };
      connector = createStatusConnector(upstream, upstreamTrust);
    }
    return {
      enrollmentSecretName,
      dbPath, operatorOrigin: string(config.operatorOrigin), tls, clock,
      ...identity,
      connector,
      custody: createKeyVaultCustody(record(config.keyVault) as unknown as KeyVaultConfig, overrides?.vaultClients),
      oidc: { issuer: string(oidc.issuer), clientId: string(oidc.clientId),
        authorizationEndpoint: string(oidc.authorizationEndpoint), tokenEndpoint: string(oidc.tokenEndpoint) },
      oidcFetch: overrides?.oidcFetch,
    };
  } catch {
    throw new TypeError("Invalid openPass runtime configuration");
  }
}
