import { createHash, randomBytes, randomUUID } from "node:crypto";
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
export const familyPairTables = ["vault_family_pairs", "vault_family_pair_requests", "vault_family_pair_audit"] as const;
const pairingLifetimeMs = 10 * 60 * 1000;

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

function eligibleWork(work: VaultAccount) {
  const workSignIn = parseSignInPolicy(work.signIn);
  return work.organization?.role === "member" && Boolean(work.directory) && workSignIn?.allowPrimary === false &&
    Boolean(workSignIn.bindings.length);
}

function eligiblePersonal(personal: VaultAccount) {
  if (!personal.family?.bootstrapOrganizer || personal.organization ||
      personal.directory || personal.sharedGuest || personal.managedTravel || personal.recoveryScope?.kind === "organization") {
    return false;
  }
  const personalSignIn = parseSignInPolicy(personal.signIn);
  return personalSignIn?.allowPrimary !== false && !personalSignIn?.bindings.length;
}

function eligiblePair(work: VaultAccount, personal: VaultAccount | undefined): personal is VaultAccount {
  return eligibleWork(work) && personal !== undefined && eligiblePersonal(personal) && personal.tenant !== work.tenant;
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
  function resolved(actor: Actor) {
    const participant = participants.get(actor.subject);
    if (participant && actor.issuer === issuer && participant.pair[participant.side].tenant === actor.tenant) return participant;
  }
  function account(actor: Actor) {
    const found = configured.get(actor.subject);
    if (actor.issuer === issuer && found?.tenant === actor.tenant) return found;
  }
  return Object.assign(resolved, {
    register(account: VaultAccount) {
      const existing = configured.get(account.subject);
      if (existing && existing.tenant !== account.tenant) throw new TypeError("Conflicting personal account binding");
      configured.set(account.subject, account);
    },
    candidate(actor: Actor): Side | undefined {
      const found = account(actor);
      if (!found || participants.has(actor.subject)) return;
      if (eligibleWork(found)) return "work";
      if (eligiblePersonal(found)) return "personal";
    },
    eligible(work: Actor, personal: Actor) {
      const workAccount = account(work);
      return workAccount !== undefined && !participants.has(work.subject) && !participants.has(personal.subject) &&
        eligiblePair(workAccount, account(personal));
    },
  });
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
    CREATE TABLE IF NOT EXISTS vault_family_pairs (
      issuer TEXT NOT NULL, work_tenant TEXT NOT NULL, work_subject TEXT NOT NULL,
      personal_tenant TEXT NOT NULL, personal_subject TEXT NOT NULL, paired_at INTEGER NOT NULL,
      PRIMARY KEY (issuer, work_tenant, work_subject), UNIQUE (issuer, personal_tenant, personal_subject)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS vault_family_pair_requests (
      issuer TEXT NOT NULL, work_tenant TEXT NOT NULL, work_subject TEXT NOT NULL,
      code_hash TEXT NOT NULL UNIQUE, expires_at INTEGER NOT NULL,
      PRIMARY KEY (issuer, work_tenant, work_subject)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS vault_family_pair_audit (
      request TEXT PRIMARY KEY, at INTEGER NOT NULL, issuer TEXT NOT NULL,
      work_tenant TEXT NOT NULL, work_subject TEXT NOT NULL,
      personal_tenant TEXT, personal_subject TEXT, side TEXT NOT NULL, action TEXT NOT NULL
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
  db.prepare("DELETE FROM vault_family_pair_requests WHERE issuer = ? AND work_tenant = ? AND work_subject = ?")
    .run(...workKey(actor));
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
  function pairFor(actor: Actor): Pair | undefined {
    const row = db.prepare(`SELECT * FROM vault_family_pairs WHERE issuer = ? AND
      ((work_tenant = ? AND work_subject = ?) OR (personal_tenant = ? AND personal_subject = ?))`)
      .get(actor.issuer, actor.tenant, actor.subject, actor.tenant, actor.subject) as
        { issuer: string; work_tenant: string; work_subject: string; personal_tenant: string; personal_subject: string } | undefined;
    if (!row) return;
    return { work: { issuer: row.issuer, tenant: row.work_tenant, subject: row.work_subject },
      personal: { issuer: row.issuer, tenant: row.personal_tenant, subject: row.personal_subject } };
  }

  function pairingAudit(work: Actor, personal: Actor | undefined, side: Side, action: string, request: string) {
    db.prepare("INSERT INTO vault_family_pair_audit VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")
      .run(request, clock(), work.issuer, work.tenant, work.subject, personal?.tenant ?? null, personal?.subject ?? null, side, action);
  }

  function issuePair(work: Actor, request: string) {
    return atomic(() => {
      if (pairFor(work)) throw new Problem(409);
      const now = clock();
      const code = randomBytes(32).toString("base64url");
      const codeHash = createHash("sha256").update("openpass-family-pair-v1:" + code).digest("hex");
      db.prepare("DELETE FROM vault_family_pair_requests WHERE expires_at <= ?").run(now);
      db.prepare(`INSERT INTO vault_family_pair_requests VALUES (?, ?, ?, ?, ?)
        ON CONFLICT (issuer, work_tenant, work_subject) DO UPDATE SET code_hash = excluded.code_hash,
        expires_at = excluded.expires_at`).run(...workKey(work), codeHash, now + pairingLifetimeMs);
      pairingAudit(work, undefined, "work", "issue", request);
      return { code, expiresAt: now + pairingLifetimeMs };
    });
  }

  function redeemPair(personal: Actor, code: string, eligible: (work: Actor, personal: Actor) => boolean,
    active: (work: Actor) => boolean, request: string) {
    if (!/^[A-Za-z0-9_-]{43}$/.test(code)) throw new Problem(400);
    return atomic(() => {
      const codeHash = createHash("sha256").update("openpass-family-pair-v1:" + code).digest("hex");
      const row = db.prepare("SELECT * FROM vault_family_pair_requests WHERE code_hash = ? AND expires_at > ?")
        .get(codeHash, clock()) as { issuer: string; work_tenant: string; work_subject: string } | undefined;
      if (!row) throw new Problem(403);
      const work = { issuer: row.issuer, tenant: row.work_tenant, subject: row.work_subject };
      if (!eligible(work, personal) || !active(work)) throw new Problem(403);
      if (pairFor(work) || pairFor(personal)) throw new Problem(409);
      db.prepare("INSERT INTO vault_family_pairs VALUES (?, ?, ?, ?, ?, ?)")
        .run(...workKey(work), personal.tenant, personal.subject, clock());
      db.prepare("DELETE FROM vault_family_pair_requests WHERE issuer = ? AND work_tenant = ? AND work_subject = ?")
        .run(...workKey(work));
      pairingAudit(work, personal, "personal", "redeem", request);
    });
  }

  function unpair({ pair, side }: Participant, request: string) {
    return atomic(() => {
      const current = pairFor(pair[side]);
      if (!current) throw new Problem(403);
      if (current.work.issuer !== pair.work.issuer || current.work.tenant !== pair.work.tenant ||
          current.work.subject !== pair.work.subject || current.personal.tenant !== pair.personal.tenant ||
          current.personal.subject !== pair.personal.subject) throw new Problem(403);
      const benefit = db.prepare(`UPDATE vault_family_benefits SET phase = 'ended'
        WHERE issuer = ? AND work_tenant = ? AND work_subject = ? AND phase <> 'ended' RETURNING *`)
        .get(...workKey(pair.work)) as Benefit | undefined;
      if (benefit) audit(db, benefit, clock(), request, side, "unpair");
      db.prepare("DELETE FROM vault_family_pairs WHERE issuer = ? AND work_tenant = ? AND work_subject = ?")
        .run(...workKey(pair.work));
      db.prepare("DELETE FROM vault_family_pair_requests WHERE issuer = ? AND work_tenant = ? AND work_subject = ?")
        .run(...workKey(pair.work));
      pairingAudit(pair.work, pair.personal, side, "unpair", request);
    });
  }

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

  return { view, offer, change, pairFor, issuePair, redeemPair, unpair };
}
