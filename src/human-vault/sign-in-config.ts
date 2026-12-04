import type { JWK, JSONWebKeySet } from "jose";
import { configuredPath, exact, readBounded, record, string } from "../config/protected-file.ts";
import { requiredAcrValues } from "./assurance.ts";
import { isAdditionalProviderId } from "./sign-in.ts";
import type { AdditionalVaultProvider, VaultOidc } from "./sign-in.ts";

type Algorithm = AdditionalVaultProvider["algorithm"];

function publicKey(raw: unknown, algorithm: Algorithm): JWK {
  const key = record(raw);
  if (algorithm === "ES256" && key.kty === "EC" && key.crv === "P-256") {
    exact(key, ["kty", "crv", "x", "y", "kid"]);
    return { kty: "EC", crv: "P-256", x: string(key.x), y: string(key.y), kid: string(key.kid) };
  }
  if (algorithm === "RS256" && key.kty === "RSA") {
    exact(key, ["kty", "n", "e", "kid"]);
    return { kty: "RSA", n: string(key.n), e: string(key.e), kid: string(key.kid) };
  }
  throw new TypeError("Unexpected public OIDC key type");
}

function parseOidc(oidc: Record<string, unknown>, algorithm: Algorithm, extra: string[] = []): VaultOidc & { jwks: JSONWebKeySet } {
  exact(oidc, ["issuer", "clientId", "authorizationEndpoint", "tokenEndpoint", "jwks", ...extra,
    ...(Object.hasOwn(oidc, "requiredAcrValues") ? ["requiredAcrValues"] : [])]);
  const jwks = record(oidc.jwks);
  exact(jwks, ["keys"]);
  if (!Array.isArray(jwks.keys) || !jwks.keys.length || jwks.keys.length > 8) throw new TypeError("Invalid public keys");
  return {
    issuer: string(oidc.issuer), clientId: string(oidc.clientId),
    authorizationEndpoint: string(oidc.authorizationEndpoint), tokenEndpoint: string(oidc.tokenEndpoint),
    requiredAcrValues: requiredAcrValues(oidc.requiredAcrValues),
    jwks: { keys: jwks.keys.map(raw => publicKey(raw, algorithm)) },
  };
}

export function primaryOidc(raw: unknown) {
  return parseOidc(record(raw), "ES256");
}

export function additionalProviders(raw: unknown): AdditionalVaultProvider[] {
  if (raw === undefined) return [];
  if (!Array.isArray(raw) || raw.length > 4) throw new TypeError("Invalid configured providers");
  return raw.map(value => {
    const provider = record(value);
    const { id, algorithm } = provider;
    if (!isAdditionalProviderId(id) || (algorithm !== "ES256" && algorithm !== "RS256")) {
      throw new TypeError("Invalid configured provider identity or algorithm");
    }
    const secretFile = Object.hasOwn(provider, "clientSecretFile") ? ["clientSecretFile"] : [];
    const oidc = parseOidc(provider, algorithm, ["id", "label", "algorithm", ...secretFile]);
    const bytes = secretFile.length ? readBounded(configuredPath(provider.clientSecretFile)) : undefined;
    const clientSecret = bytes && new TextDecoder("utf-8", { fatal: true }).decode(bytes).replace(/\r?\n$/, "");
    return { ...oidc, id, label: string(provider.label), algorithm, clientSecret };
  });
}
