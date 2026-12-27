import type { DatabaseSync } from "node:sqlite";
import { Problem } from "../api/problems.ts";

export type ReportScope = { issuer: string; tenant: string; organization: string };
type Event = { id: string; at: string; category: string; action: string; outcome: string };

export const reportingTables = ["vault_report_events"] as const;
const weekMs = 7 * 24 * 60 * 60 * 1000;

export function initializeReporting(db: DatabaseSync) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS vault_report_events (
      sequence INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE, at TEXT NOT NULL, issuer TEXT NOT NULL,
      tenant TEXT NOT NULL, organization TEXT NOT NULL, category TEXT NOT NULL, action TEXT NOT NULL, outcome TEXT NOT NULL
    ) STRICT;
    CREATE INDEX IF NOT EXISTS vault_report_event_feed ON vault_report_events (issuer, tenant, organization, sequence);
    CREATE INDEX IF NOT EXISTS vault_report_event_time ON vault_report_events (issuer, tenant, organization, at);

    CREATE TRIGGER IF NOT EXISTS capture_organization_report AFTER INSERT ON vault_organization_audit
    WHEN NEW.action IN ('create_group', 'add_member', 'remove_member', 'set_vault_policy')
    BEGIN
      INSERT INTO vault_report_events (id, at, issuer, tenant, organization, category, action, outcome)
      VALUES (lower(hex(randomblob(16))), strftime('%Y-%m-%dT%H:%M:%fZ', NEW.at / 1000.0, 'unixepoch'),
        NEW.issuer, NEW.tenant, NEW.organization, 'organization', NEW.action, 'succeeded');
    END;

    CREATE TRIGGER IF NOT EXISTS capture_directory_report AFTER INSERT ON vault_directory_audit
    BEGIN
      INSERT INTO vault_report_events (id, at, issuer, tenant, organization, category, action, outcome)
      VALUES (lower(hex(randomblob(16))), strftime('%Y-%m-%dT%H:%M:%fZ', NEW.at / 1000.0, 'unixepoch'),
        NEW.issuer, NEW.tenant, NEW.organization, 'directory',
        CASE WHEN NEW.active = 1 THEN 'reconcile_user' ELSE 'suspend_user' END, 'succeeded');
    END;

    CREATE TRIGGER IF NOT EXISTS capture_shared_vault_report AFTER INSERT ON shared_vault_audit
    WHEN NEW.action IN ('open_shared_vault', 'list_shared_members', 'list_shared_items', 'write_shared_item',
        'set_shared_member', 'remove_shared_member')
      AND NEW.status IN (200, 201, 403, 409, 423)
    BEGIN
      INSERT INTO vault_report_events (id, at, issuer, tenant, organization, category, action, outcome)
      SELECT lower(hex(randomblob(16))), NEW.at, p.issuer, p.tenant, p.organization, 'shared_vault', NEW.action,
        CASE WHEN NEW.status = 409 THEN 'conflict' WHEN NEW.status >= 400 THEN 'denied' ELSE 'succeeded' END
      FROM vault_organization_policies p
      WHERE p.vault = NEW.vault AND p.issuer = NEW.issuer AND p.tenant = NEW.tenant;
    END;
  `);
}

function scopeKey({ issuer, tenant, organization }: ReportScope) {
  return [issuer, tenant, organization] as const;
}

// Both the dashboard and daily subscriber exports count the same recorded activity.
export const activityCountsSql = `
  COUNT(CASE WHEN action = 'list_shared_items' AND outcome = 'succeeded' THEN 1 END) AS sharedReads,
  COUNT(CASE WHEN action = 'write_shared_item' AND outcome = 'succeeded' THEN 1 END) AS sharedWrites,
  COUNT(CASE WHEN category = 'shared_vault' AND outcome = 'denied' THEN 1 END) AS deniedSharedAccess,
  COUNT(CASE WHEN action = 'suspend_user' THEN 1 END) AS directorySuspensions
`;

export function organizationReporting(db: DatabaseSync, clock: () => number) {
  function report(scope: ReportScope) {
    const now = clock();
    const since = new Date(now - weekMs).toISOString();
    const through = new Date(now).toISOString();
    const key = scopeKey(scope);
    const counts = db.prepare(`
      SELECT (SELECT COUNT(*) FROM vault_organization_policies WHERE issuer = ? AND tenant = ? AND organization = ?) AS managedVaults,
        ${activityCountsSql}
      FROM vault_report_events
      WHERE issuer = ? AND tenant = ? AND organization = ? AND at >= ? AND at <= ?
    `).get(...key, ...key, since, through);
    return { organization: scope.organization, since, through, ...counts };
  }

  function events(scope: ReportScope, after: string | null, limit: number) {
    const key = scopeKey(scope);
    let start = 0;
    if (after !== null) {
      const row = db.prepare(`
        SELECT sequence FROM vault_report_events WHERE issuer = ? AND tenant = ? AND organization = ? AND id = ?
      `).get(...key, after);
      if (!row) throw new Problem(409);
      start = Number(row.sequence);
    }
    const rows = db.prepare(`
      SELECT id, at, category, action, outcome FROM vault_report_events
      WHERE issuer = ? AND tenant = ? AND organization = ? AND sequence > ? ORDER BY sequence LIMIT ?
    `).all(...key, start, limit + 1) as Event[];
    const events = rows.slice(0, limit);
    return { events, nextCursor: events.at(-1)?.id ?? after, hasMore: rows.length > limit };
  }

  return { report, events };
}
