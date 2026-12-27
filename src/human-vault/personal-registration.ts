import { randomUUID } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { Problem } from "../api/problems.ts";
import type { VaultAccount } from "./recovery-scope.ts";

export const personalRegistrationTables = ["vault_registered_personal_accounts", "vault_personal_registration_audit"] as const;
const maxRegisteredAccounts = 10_000;

type Row = { issuer: string; subject: string; tenant: string; family: string };

function account(row: Row): VaultAccount {
  return { subject: row.subject, tenant: row.tenant, family: { id: row.family, bootstrapOrganizer: true } };
}

export function initializePersonalRegistration(db: DatabaseSync) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS vault_registered_personal_accounts (
      issuer TEXT NOT NULL, subject TEXT NOT NULL, tenant TEXT NOT NULL UNIQUE,
      family TEXT NOT NULL UNIQUE, created_at INTEGER NOT NULL,
      PRIMARY KEY (issuer, subject)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS vault_personal_registration_audit (
      event TEXT PRIMARY KEY, at INTEGER NOT NULL, issuer TEXT NOT NULL,
      subject TEXT NOT NULL, tenant TEXT NOT NULL, action TEXT NOT NULL
    ) STRICT;
  `);
}

export function personalRegistrations(db: DatabaseSync, clock: () => number,
  atomic: <T>(operation: () => T) => T) {
  function find(issuer: string, subject: string): VaultAccount | undefined {
    const row = db.prepare(`SELECT issuer, subject, tenant, family FROM vault_registered_personal_accounts
      WHERE issuer = ? AND subject = ?`).get(issuer, subject) as Row | undefined;
    return row && account(row);
  }

  function list(issuer: string): VaultAccount[] {
    const rows = db.prepare(`SELECT issuer, subject, tenant, family FROM vault_registered_personal_accounts
      WHERE issuer = ? ORDER BY subject`).all(issuer) as Row[];
    return rows.map(account);
  }

  function create(issuer: string, subject: string): VaultAccount {
    if (!subject || subject.length > 512) throw new Problem(401);
    return atomic(() => {
      const existing = find(issuer, subject);
      if (existing) return existing;
      const count = db.prepare("SELECT COUNT(*) AS total FROM vault_registered_personal_accounts")
        .get() as { total: number };
      if (count.total >= maxRegisteredAccounts) throw new Problem(503);
      const tenant = "personal-" + randomUUID();
      db.prepare("INSERT INTO vault_registered_personal_accounts VALUES (?, ?, ?, ?, ?)")
        .run(issuer, subject, tenant, tenant, clock());
      db.prepare("INSERT INTO vault_personal_registration_audit VALUES (?, ?, ?, ?, ?, ?)")
        .run(randomUUID(), clock(), issuer, subject, tenant, "create");
      return { subject, tenant, family: { id: tenant, bootstrapOrganizer: true } };
    });
  }

  return { find, list, create };
}
