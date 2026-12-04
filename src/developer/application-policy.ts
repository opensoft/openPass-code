import { Problem } from "../api/problems.ts";
import { exact, record } from "../config/protected-file.ts";
import { matchesBearer } from "../human-vault/machine-credentials.ts";
import { environmentName, maxEntries } from "./environment.ts";

const maxCredentialLifetimeMs = 24 * 60 * 60 * 1000;
const digestPattern = /^[a-f0-9]{64}$/;
type Credential = { digest: Buffer; validity?: { issuedAt: number; expiresAt: number } };
type Application = { id: string; aliases: Set<string>; credentials: Credential[] };

function validNames(value: unknown): value is string[] {
  return Array.isArray(value) && value.length > 0 && value.length <= maxEntries &&
    value.every(name => typeof name === "string" && environmentName(name)) && new Set(value).size === value.length;
}

function instant(value: unknown): number {
  if (typeof value !== "string") throw new TypeError("Invalid application credential timestamp");
  const date = new Date(value);
  if (!Number.isFinite(date.valueOf()) || date.toISOString() !== value) {
    throw new TypeError("Expected a canonical UTC credential timestamp");
  }
  return date.valueOf();
}

function readCredential(value: unknown, leased: boolean, assigned: Set<string>): Credential {
  const entry = leased ? record(value) : { sha256: value };
  if (leased) exact(entry, ["sha256", "issuedAt", "expiresAt"]);
  const { sha256 } = entry;
  if (typeof sha256 !== "string" || !digestPattern.test(sha256) || assigned.has(sha256)) {
    throw new TypeError("Invalid application credential digest");
  }
  assigned.add(sha256);
  const digest = Buffer.from(sha256, "hex");
  if (!leased) return { digest };
  const issuedAt = instant(entry.issuedAt);
  const expiresAt = instant(entry.expiresAt);
  if (expiresAt <= issuedAt || expiresAt - issuedAt > maxCredentialLifetimeMs) {
    throw new TypeError("Invalid application credential lifetime");
  }
  return { digest, validity: { issuedAt, expiresAt } };
}

export function applicationPolicy(value: unknown, clock = Date.now) {
  const policy = record(value);
  exact(policy, ["applications"]);
  if (!Array.isArray(policy.applications) || policy.applications.length > 16) throw new TypeError("Invalid application policy");
  const ids = new Set<string>();
  const assigned = new Set<string>();
  const applications: Application[] = policy.applications.map(entry => {
    const config = record(entry);
    const leased = Object.hasOwn(config, "credentials");
    const credentialKey = leased ? "credentials" : "tokenSha256";
    exact(config, ["id", "aliases", credentialKey]);
    const { id, aliases, [credentialKey]: values } = config;
    if (typeof id !== "string" || !environmentName(id) || ids.has(id) || !validNames(aliases) ||
        !Array.isArray(values) || values.length < 1 || values.length > 2) {
      throw new TypeError("Invalid application policy");
    }
    ids.add(id);
    const credentials = values.map(value => readCredential(value, leased, assigned));
    return { id, aliases: new Set(aliases), credentials };
  });

  return (headers: string[] | undefined) => {
    for (const { id, aliases, credentials } of applications) {
      const credential = credentials.find(({ digest }) => matchesBearer(headers, digest));
      if (credential) {
        const { validity } = credential;
        const now = clock();
        return { id, aliases, active: !validity || (validity.issuedAt <= now && now < validity.expiresAt) };
      }
    }
    throw new Problem(401);
  };
}
