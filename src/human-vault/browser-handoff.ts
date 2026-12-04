import { randomUUID } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { Problem } from "../api/problems.ts";
import { exact, record } from "../config/protected-file.ts";
import { isMachineToken, machineTokenDigest, matchesBearer, readMachineToken } from "./machine-credentials.ts";
import type { VaultAccount } from "./recovery-scope.ts";
import type { Actor } from "./store.ts";

export type BrowserHandoffGrant = { agent: string; ownerSubject: string; site: string; expiresAt: string; token: string };
type Grant = { agent: string; owner: Actor; site: string; expires: number; digest: Buffer };
type Handoff = { id: string; expires: number; epoch: string | null; status: "pending" | "approved" | "declined" };
type HandoffDecision = Exclude<Handoff["status"], "pending">;
type HandoffAudit = (grant: Grant, id: string, at: number, outcome: Handoff["status"]) => void;
export const browserHandoffTables = ["vault_browser_handoff_audit"] as const;
const action = "open-sign-in";
const requestLifetime = 120_000;

export function configuredBrowserHandoffs(value: unknown): BrowserHandoffGrant[] {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.length > 16) throw new TypeError("Invalid browser handoff policy");
  return value.map(entry => {
    const config = record(entry);
    exact(config, ["agent", "ownerSubject", "site", "expiresAt", "tokenFile"]);
    const { agent, ownerSubject, site, expiresAt } = config;
    if (typeof agent !== "string" || typeof ownerSubject !== "string" || typeof site !== "string" || typeof expiresAt !== "string") {
      throw new TypeError("Invalid browser handoff policy");
    }
    return { agent, ownerSubject, site, expiresAt, token: readMachineToken(config.tokenFile) };
  });
}

function validateSite(site: string) {
  const url = new URL(site);
  if (site.length > 512 || url.protocol !== "https:" || url.href !== site ||
      url.username || url.password || /[?#]/.test(site)) throw new TypeError("Expected a canonical HTTPS sign-in URL");
}

export function initializeBrowserHandoffAudit(db: DatabaseSync) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS vault_browser_handoff_audit (
      id TEXT NOT NULL, at INTEGER NOT NULL, issuer TEXT NOT NULL, tenant TEXT NOT NULL,
      owner TEXT NOT NULL, agent TEXT NOT NULL, site TEXT NOT NULL, outcome TEXT NOT NULL,
      PRIMARY KEY (id, outcome)
    ) STRICT;
  `);
}

export function browserHandoffAudit(db: DatabaseSync): HandoffAudit {
  const insert = db.prepare("INSERT INTO vault_browser_handoff_audit VALUES (?, ?, ?, ?, ?, ?, ?, ?)");
  return ({ owner, agent, site }, id, at, outcome) => {
    insert.run(id, at, owner.issuer, owner.tenant, owner.subject, agent, site, outcome);
  };
}

function sameActor(left: Actor, right: Actor) {
  return left.issuer === right.issuer && left.tenant === right.tenant && left.subject === right.subject;
}

export function browserHandoffs(options: {
  entries: readonly BrowserHandoffGrant[]; accounts: readonly VaultAccount[]; issuer: string;
  reservedTokens: readonly string[]; clock: () => number; eligibleEpoch: (actor: Actor) => string | null | undefined;
  audit: HandoffAudit;
}) {
  const { entries, accounts, issuer, reservedTokens, clock, eligibleEpoch, audit } = options;
  if (entries.length > 16) throw new TypeError("Too many browser handoff grants");
  const grants = new Map<string, Grant>();
  const pending = new Map<string, Handoff>();
  const accountsBySubject = new Map(accounts.map(account => [account.subject, account]));
  const tokens = new Set(reservedTokens);
  for (const { agent, ownerSubject, site, expiresAt, token } of entries) {
    const owner = accountsBySubject.get(ownerSubject);
    const expires = Date.parse(expiresAt);
    if (!/^[a-z][a-z0-9-]{0,47}$/.test(agent) || grants.has(agent) || !owner || owner.sharedGuest ||
        !Number.isSafeInteger(expires) || new Date(expires).toISOString() !== expiresAt ||
        !isMachineToken(token) || tokens.has(token)) throw new TypeError("Invalid browser handoff grant");
    validateSite(site);
    tokens.add(token);
    grants.set(agent, { agent, owner: { issuer, tenant: owner.tenant, subject: owner.subject },
      site, expires, digest: machineTokenDigest(token) });
  }

  function authorize(agent: string, headers: string[] | undefined) {
    const grant = grants.get(agent);
    if (!grant || !matchesBearer(headers, grant.digest)) throw new Problem(401);
    return grant;
  }

  function current(grant: Grant, now: number, epoch: string | null) {
    const handoff = pending.get(grant.agent);
    if (handoff && handoff.expires > now && handoff.epoch === epoch) return handoff;
  }

  function activeEpoch(grant: Grant, now: number) {
    const epoch = eligibleEpoch(grant.owner);
    if (grant.expires <= now || epoch === undefined) throw new Problem(403);
    return epoch;
  }

  function request(grant: Grant, site: unknown, requestedAction: unknown) {
    const now = clock();
    const epoch = activeEpoch(grant, now);
    if (site !== grant.site || requestedAction !== action) throw new Problem(403);
    if (current(grant, now, epoch)) throw new Problem(409);
    const handoff: Handoff = { id: randomUUID(), expires: Math.min(now + requestLifetime, grant.expires), epoch, status: "pending" };
    audit(grant, handoff.id, now, "pending");
    pending.set(grant.agent, handoff);
    return { id: handoff.id, expiresAt: handoff.expires, status: handoff.status };
  }

  function status(grant: Grant, id: string) {
    const now = clock();
    const handoff = current(grant, now, activeEpoch(grant, now));
    if (!handoff || handoff.id !== id) throw new Problem(403);
    return { status: handoff.status };
  }

  function list(actor: Actor) {
    const now = clock();
    const epoch = eligibleEpoch(actor);
    if (epoch === undefined) return [];
    return [...grants.values()].flatMap(grant => {
      if (!sameActor(actor, grant.owner) || grant.expires <= now) return [];
      const handoff = current(grant, now, epoch);
      return handoff?.status === "pending" ? [{ id: handoff.id, agent: grant.agent, site: grant.site, action, expiresAt: handoff.expires }] : [];
    });
  }

  function decide(actor: Actor, id: string, decision: HandoffDecision) {
    const now = clock();
    const grant = [...grants.values()].find(candidate => sameActor(actor, candidate.owner) && pending.get(candidate.agent)?.id === id);
    if (!grant) throw new Problem(403);
    const handoff = current(grant, now, activeEpoch(grant, now));
    if (!handoff || handoff.status !== "pending") throw new Problem(409);
    audit(grant, id, now, decision);
    handoff.status = decision;
    return decision === "approved" ? { site: grant.site } : {};
  }

  return { authorize, request, status, list, decide, available: (actor: Actor) =>
    [...grants.values()].some(grant => sameActor(actor, grant.owner) && grant.expires > clock() && eligibleEpoch(actor) !== undefined) };
}
