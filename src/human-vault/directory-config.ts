import { configuredPath, exact, readBounded, record, string } from "../config/protected-file.ts";
import type { DirectoryConnector } from "./directory.ts";
import { isOrganizationId } from "./organizations.ts";

export function directoryConnectors(raw: unknown): DirectoryConnector[] {
  if (raw === undefined) return [];
  if (!Array.isArray(raw) || raw.length > 16) throw new TypeError("Invalid directory connectors");
  return raw.map(value => {
    const config = record(value);
    exact(config, ["id", "tenant", "organization", "groups", "tokenFile"]);
    const { groups } = config;
    if (!Array.isArray(groups) || !groups.every(isOrganizationId)) throw new TypeError("Invalid directory group list");
    const token = new TextDecoder("utf-8", { fatal: true }).decode(readBounded(configuredPath(config.tokenFile))).replace(/\r?\n$/, "");
    return { id: string(config.id), tenant: string(config.tenant), organization: string(config.organization), groups, token };
  });
}
