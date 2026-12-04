import { randomUUID } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { Problem } from "../api/problems.ts";
import { exact, record } from "../config/protected-file.ts";
import type { VaultAccount } from "./recovery-scope.ts";
import { parseSignInPolicy } from "./sign-in.ts";
import type { Actor } from "./store.ts";

type Pair = { work: Actor; personal: Actor };
type Side = "work" | "personal";
type Participant = { pair: Pair; side: Side };
type Phase = "pending" | "active" | "ended";
type Benefit = {
  issuer: string; work_tenant: string; work_subject: string; personal_tenant: string; personal_subject: string;
  id: string; epoch: string; phase: Phase; expires_at: number;
};
type Eligibility = () => string | null | undefined;
const offerLifetimeMs = 48 * 60 * 60 * 1000;
export const familyBenefitTables = ["vault_family_benefits", "vault_family_benefit_audit"] as const;

export function familyBenefitConfig(raw: unknown): { personalSubject: string } | undefined {
  if (raw === undefined) return;
  const config = record(raw);
  exact(config, ["personalSubject"]);
  const { personalSubject } = config;
  if (typeof personalSubject !== "string" || !personalSubject.length || personalSubject.length > 512) {
    throw new TypeError("Invalid personal family benefit account");
  }
  return { personalSubject };
}

function actorFor({ tenant, subject }: VaultAccount, issuer: string): Actor {
  return { issuer, tenant, subject };
}

function eligiblePair(work: VaultAccount, personal: VaultAccount | undefined): personal is VaultAccount {
  const workSignIn = parseSignInPolicy(work.signIn);
  if (work.organization?.role !== "member" || !work.directory || workSignIn?.allowPrimary !== false) return false;
  if (!personal?.family?.bootstrapOrganizer || personal.tenant === work.tenant || personal.organization ||
      personal.directory || personal.sharedGuest || personal.managedTravel || personal.recoveryScope?.kind === "organization") {
    return false;
  }
  const personalSignIn = parseSignInPolicy(personal.signIn);
  return personalSignIn?.allowPrimary !== false && !personalSignIn?.bindings.length;
}

export function familyBenefitPolicy(accounts: readonly VaultAccount[], issuer: string) {
  const configured = new Map(accounts.map(account => [account.subject, account]));
  const participants = new Map<string, Participant>();
  for (const work of accounts) {
    const benefit = familyBenefitConfig(work.familyBenefit);
    if (!benefit) continue;
    const personal = configured.get(benefit.personalSubject);
    if (!eligiblePair(work, personal) || participants.has(work.subject) || participants.has(personal.subject)) {
      throw new TypeError("Invalid family benefit account pairing");
    }
    const pair = { work: actorFor(work, issuer), personal: actorFor(personal, issuer) };
    participants.set(work.subject, { pair, side: "work" });
    participants.set(personal.subject, { pair, side: "personal" });
  }
  return (actor: Actor) => {
    const participant = participants.get(actor.subject);
    if (participant && actor.issuer === issuer && participant.pair[participant.side].tenant === actor.tenant) return participant;
  };
}

export function initializeFamilyBenefits(db: DatabaseSync) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS vault_family_benefits (
      issuer TEXT NOT NULL, work_tenant TEXT NOT NULL, work_subject TEXT NOT NULL,
      personal_tenant TEXT NOT NULL, personal_subject TEXT NOT NULL, id TEXT NOT NULL UNIQUE,
      epoch TEXT NOT NULL, phase TEXT NOT NULL CHECK (phase IN ('pending', 'active', 'ended')), expires_at INTEGER NOT NULL,
      PRIMARY KEY (issuer, work_tenant, work_subject)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS vault_family_benefit_audit (
      request TEXT PRIMARY KEY, at INTEGER NOT NULL, issuer TEXT NOT NULL, work_tenant TEXT NOT NULL, work_subject TEXT NOT NULL,
      personal_tenant TEXT NOT NULL, personal_subject TEXT NOT NULL, id TEXT NOT NULL, side TEXT NOT NULL, action TEXT NOT NULL
    ) STRICT;
  `);
}

function workKey(actor: Actor) {
  return [actor.issuer, actor.tenant, actor.subject] as const;
}

function audit(db: DatabaseSync, row: Benefit, now: number, request: string, side: Side | "directory", action: string) {
  db.prepare("INSERT INTO vault_family_benefit_audit VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
    .run(request, now, row.issuer, row.work_tenant, row.work_subject, row.personal_tenant, row.personal_subject, row.id, side, action);
}

// Directory suspension calls this inside the same transaction as work access retirement.
export function retireWorkFamilyBenefit(db: DatabaseSync, actor: Actor, now: number, request: string) {
  const row = db.prepare(`
    UPDATE vault_family_benefits SET phase = 'ended'
    WHERE issuer = ? AND work_tenant = ? AND work_subject = ? AND phase <> 'ended' RETURNING *
  `).get(...workKey(actor)) as Benefit | undefined;
  if (row) audit(db, row, now, request, "directory", "offboard");
}

function currentPhase(row: Benefit, epoch: ReturnType<Eligibility>, now: number): Phase {
  if (row.epoch !== epoch || (row.phase === "pending" && row.expires_at <= now)) return "ended";
  return row.phase;
}

export function familyBenefits(db: DatabaseSync, clock: () => number, atomic: <T>(operation: () => T) => T) {
  function find({ work, personal }: Pair) {
    return db.prepare(`
      SELECT * FROM vault_family_benefits WHERE issuer = ? AND work_tenant = ? AND work_subject = ?
        AND personal_tenant = ? AND personal_subject = ?
    `).get(...workKey(work), personal.tenant, personal.subject) as Benefit | undefined;
  }

  function view({ pair, side }: Participant, eligibility: Eligibility) {
    const epoch = eligibility();
    const row = find(pair);
    if (!row) return { side, phase: epoch ? "available" : "unavailable" };
    const phase = currentPhase(row, epoch, clock());
    return { side, phase, ...(phase !== "ended" && { id: row.id }),
      ...(phase === "pending" && { expiresAt: row.expires_at }) };
  }

  function offer({ pair, side }: Participant, eligibility: Eligibility, request: string) {
    return atomic(() => {
      const epoch = eligibility();
      if (side !== "work" || typeof epoch !== "string") throw new Problem(403);
      const current = find(pair);
      const now = clock();
      if (current && currentPhase(current, epoch, now) !== "ended") throw new Problem(409);
      const id = randomUUID();
      const row = db.prepare(`
        INSERT INTO vault_family_benefits VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?)
        ON CONFLICT (issuer, work_tenant, work_subject) DO UPDATE SET
          personal_tenant = excluded.personal_tenant, personal_subject = excluded.personal_subject,
          id = excluded.id, epoch = excluded.epoch, phase = excluded.phase, expires_at = excluded.expires_at
        RETURNING *
      `).get(...workKey(pair.work), pair.personal.tenant, pair.personal.subject, id, epoch, now + offerLifetimeMs) as Benefit;
      audit(db, row, now, request, side, "offer");
    });
  }

  function change({ pair, side }: Participant, eligibility: Eligibility, id: string, action: "accept" | "unlink", request: string) {
    return atomic(() => {
      const row = find(pair);
      const now = clock();
      if (action === "accept" && side !== "personal") throw new Problem(403);
      if (!row || row.id !== id) throw new Problem(403);
      const phase = currentPhase(row, eligibility(), now);
      if (phase === "ended" || (action === "accept" && phase !== "pending")) throw new Problem(409);
      db.prepare("UPDATE vault_family_benefits SET phase = ? WHERE id = ?")
        .run(action === "accept" ? "active" : "ended", id);
      audit(db, row, now, request, side, action);
    });
  }

  return { view, offer, change };
}
