import { closeSync, openSync, readSync } from "node:fs";
import { open } from "node:fs/promises";
import { isAbsolute } from "node:path";
import { createSecureContext } from "node:tls";
import { createIdentityVerifier } from "./auth/index.ts";
import type { GrantResolver, IdentityConfig } from "./auth/index.ts";
import { createStatusConnector } from "./connector/status.ts";
import { createKeyVaultCustody } from "./custody/key-vault.ts";
import type { KeyVaultConfig } from "./custody/key-vault.ts";
import type { OpenPassOptions } from "./server.ts";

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
function grantResolver(path: string, clock: () => number): GrantResolver {
  return async (reference, signal) => {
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
      const snapshot = record(JSON.parse(bytes.subarray(0, used).toString("utf8")));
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
    } finally {
      await file.close();
    }
  };
}

export function loadRuntimeOptions(
  configPath: string, dbPath: string, overrides?: { vaultClients?: VaultClients; oidcFetch?: typeof globalThis.fetch; clock?: () => number },
): OpenPassOptions {
  try {
    const config = record(JSON.parse(readBounded(configuredPath(configPath)).toString("utf8")));
    const { upstreamCaFile, enrollmentSecretName, ...required } = config;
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
    return {
      enrollmentSecretName,
      dbPath, operatorOrigin: string(config.operatorOrigin), tls, clock,
      identity: createIdentityVerifier(identityConfig as unknown as IdentityConfig, grantResolver(configuredPath(config.grantsFile), clock), clock),
      connector: createStatusConnector(string(config.upstreamOrigin), upstreamTrust),
      custody: createKeyVaultCustody(record(config.keyVault) as unknown as KeyVaultConfig, overrides?.vaultClients),
      oidc: { issuer: string(oidc.issuer), clientId: string(oidc.clientId),
        authorizationEndpoint: string(oidc.authorizationEndpoint), tokenEndpoint: string(oidc.tokenEndpoint) },
      oidcFetch: overrides?.oidcFetch,
    };
  } catch {
    throw new TypeError("Invalid openPass runtime configuration");
  }
}
