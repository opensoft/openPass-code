import { Problem } from "../api/problems.ts";
import { exact, record } from "../config/protected-file.ts";
import { matchesBearer } from "../human-vault/machine-credentials.ts";
import { environmentName, maxEntries } from "./environment.ts";

type Application = { id: string; aliases: Set<string>; digests: Buffer[] };

function validNames(value: unknown, limit: number): value is string[] {
  return Array.isArray(value) && value.length > 0 && value.length <= limit &&
    value.every(name => typeof name === "string" && environmentName(name)) && new Set(value).size === value.length;
}

export function applicationPolicy(value: unknown) {
  const policy = record(value);
  exact(policy, ["applications"]);
  if (!Array.isArray(policy.applications) || policy.applications.length > 16) throw new TypeError("Invalid application policy");
  const ids = new Set<string>();
  const assigned = new Set<string>();
  const applications: Application[] = policy.applications.map(entry => {
    const config = record(entry);
    exact(config, ["id", "aliases", "tokenSha256"]);
    const { id, aliases, tokenSha256 } = config;
    if (typeof id !== "string" || !environmentName(id) || ids.has(id) || !validNames(aliases, maxEntries) ||
        !Array.isArray(tokenSha256) || tokenSha256.length < 1 || tokenSha256.length > 2) {
      throw new TypeError("Invalid application policy");
    }
    ids.add(id);
    const digests = tokenSha256.map((digest: unknown) => {
      if (typeof digest !== "string" || !/^[a-f0-9]{64}$/.test(digest) || assigned.has(digest)) {
        throw new TypeError("Invalid application credential digest");
      }
      assigned.add(digest);
      return Buffer.from(digest, "hex");
    });
    return { id, aliases: new Set(aliases), digests };
  });
  return (headers: string[] | undefined) => {
    const application = applications.find(({ digests }) => digests.some(digest => matchesBearer(headers, digest)));
    if (!application) throw new Problem(401);
    return application;
  };
}
