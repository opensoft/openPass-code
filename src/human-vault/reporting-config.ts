import { Problem } from "../api/problems.ts";
import { exact, record, string } from "../config/protected-file.ts";
import { isMachineToken, machineTokenDigest, matchesBearer, readMachineToken } from "./machine-credentials.ts";
import { isOrganizationId } from "./organizations.ts";
import type { ReportScope } from "./reporting.ts";

export type EventSubscriber = { id: string; tenant: string; organization: string; token: string };

export function configuredEventSubscribers(raw: unknown): EventSubscriber[] {
  if (raw === undefined) return [];
  if (!Array.isArray(raw) || raw.length > 16) throw new TypeError("Invalid event subscribers");
  return raw.map(value => {
    const config = record(value);
    exact(config, ["id", "tenant", "organization", "tokenFile"]);
    return { id: string(config.id), tenant: string(config.tenant), organization: string(config.organization),
      token: readMachineToken(config.tokenFile) };
  });
}

export function eventSubscribers(entries: readonly EventSubscriber[], issuer: string, directoryTokens: readonly string[]) {
  if (entries.length > 16) throw new TypeError("Too many event subscribers");
  const routes = new Map<string, { scope: ReportScope; digest: Buffer }>();
  const tokens = new Set(directoryTokens);
  for (const { id, tenant, organization, token } of entries) {
    if (!isOrganizationId(id) || typeof tenant !== "string" || !tenant.length || tenant.length > 2048 ||
        !isOrganizationId(organization) || !isMachineToken(token) || routes.has(id) || tokens.has(token)) {
      throw new TypeError("Invalid event subscriber");
    }
    tokens.add(token);
    routes.set(id, { scope: { issuer, tenant, organization }, digest: machineTokenDigest(token) });
  }

  return (id: string, authorization: string[] | undefined): ReportScope => {
    const route = routes.get(id);
    if (!route || !matchesBearer(authorization, route.digest)) throw new Problem(401);
    return route.scope;
  };
}
