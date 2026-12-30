import type { DatabaseSync } from "node:sqlite";

// These triggers run in the same transaction as an organization or directory
// membership change. No subsequent list request is needed to retire a grant.
export function initializeEmployees(db: DatabaseSync) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS employee_scopes (
      scope TEXT PRIMARY KEY, issuer TEXT NOT NULL, tenant TEXT NOT NULL, company TEXT NOT NULL,
      UNIQUE(issuer,tenant,company)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS employee_items (
      scope TEXT NOT NULL REFERENCES employee_scopes(scope), id TEXT NOT NULL, creator TEXT NOT NULL, holder TEXT,
      revision INTEGER NOT NULL, generation INTEGER NOT NULL, rotate INTEGER NOT NULL,
      PRIMARY KEY(scope,id)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS employee_history (
      scope TEXT NOT NULL, id TEXT NOT NULL, revision INTEGER NOT NULL, envelope TEXT NOT NULL,
      key_id TEXT NOT NULL UNIQUE, kid TEXT NOT NULL, PRIMARY KEY(scope,id,revision),
      FOREIGN KEY(scope,id) REFERENCES employee_items(scope,id)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS employee_incidents (
      scope TEXT NOT NULL, item TEXT NOT NULL, id TEXT NOT NULL,
      version INTEGER NOT NULL CHECK (version >= 1), sealed TEXT NOT NULL,
      key_id TEXT NOT NULL UNIQUE, kid TEXT NOT NULL, PRIMARY KEY(scope,id),
      FOREIGN KEY(scope,item) REFERENCES employee_items(scope,id)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS employee_incident_revisions (
      scope TEXT NOT NULL, item TEXT NOT NULL, id TEXT NOT NULL,
      version INTEGER NOT NULL CHECK (version >= 1), sealed TEXT NOT NULL,
      key_id TEXT NOT NULL UNIQUE, kid TEXT NOT NULL, PRIMARY KEY(scope,id,version),
      FOREIGN KEY(scope,id) REFERENCES employee_incidents(scope,id)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS employee_breach_coverage (
      scope TEXT NOT NULL, principal TEXT NOT NULL,
      version INTEGER NOT NULL CHECK (version >= 1),
      inventory_digest TEXT NOT NULL, sealed TEXT NOT NULL,
      key_id TEXT NOT NULL UNIQUE, kid TEXT NOT NULL,
      PRIMARY KEY(scope,principal)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS employee_notice_choices (
      scope TEXT NOT NULL REFERENCES employee_scopes(scope), principal TEXT NOT NULL,
      subject TEXT NOT NULL, version INTEGER NOT NULL CHECK (version >= 1),
      sealed TEXT NOT NULL, key_id TEXT NOT NULL UNIQUE, kid TEXT NOT NULL,
      PRIMARY KEY(scope,principal)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS employee_notice_deliveries (
      scope TEXT NOT NULL REFERENCES employee_scopes(scope), principal TEXT NOT NULL,
      subject TEXT NOT NULL, version INTEGER NOT NULL CHECK (version >= 1),
      sealed TEXT NOT NULL, key_id TEXT NOT NULL UNIQUE, kid TEXT NOT NULL,
      PRIMARY KEY(scope,principal)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS employee_grants (
      scope TEXT NOT NULL, id TEXT NOT NULL, recipient TEXT NOT NULL, role TEXT NOT NULL,
      PRIMARY KEY(scope,id,recipient), FOREIGN KEY(scope,id) REFERENCES employee_items(scope,id)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS employee_departures (
      scope TEXT NOT NULL, subject TEXT NOT NULL, PRIMARY KEY(scope,subject)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS employee_events (
      event TEXT PRIMARY KEY, at INTEGER NOT NULL, scope TEXT NOT NULL, actor TEXT NOT NULL,
      action TEXT NOT NULL, reason TEXT, item TEXT, revision INTEGER, previous TEXT, recipient TEXT,
      outcome TEXT NOT NULL, operation TEXT, receipt TEXT, UNIQUE(scope,operation)
    ) STRICT;
    CREATE TRIGGER IF NOT EXISTS employee_directory_exit AFTER UPDATE OF active ON vault_directory_users
    WHEN NEW.active=0 AND OLD.active=1 BEGIN
      DELETE FROM employee_notice_choices WHERE subject=OLD.subject AND scope IN
        (SELECT scope FROM employee_scopes WHERE issuer=OLD.issuer AND tenant=OLD.tenant);
      DELETE FROM employee_notice_deliveries WHERE subject=OLD.subject AND scope IN
        (SELECT scope FROM employee_scopes WHERE issuer=OLD.issuer AND tenant=OLD.tenant);
      UPDATE employee_items SET generation=generation+1, rotate=1,
        holder=CASE WHEN holder='user:'||OLD.subject THEN NULL ELSE holder END
        WHERE scope IN (SELECT scope FROM employee_scopes WHERE issuer=OLD.issuer AND tenant=OLD.tenant)
        AND (holder='user:'||OLD.subject OR (scope,id) IN
          (SELECT scope,id FROM employee_grants WHERE recipient='user:'||OLD.subject));
      DELETE FROM employee_grants WHERE recipient='user:'||OLD.subject
        AND scope IN (SELECT scope FROM employee_scopes WHERE issuer=OLD.issuer AND tenant=OLD.tenant);
    END;
  `);
  for (const event of ["INSERT", "DELETE"]) {
    const row = event === "INSERT" ? "NEW" : "OLD";
    const scope = `(SELECT scope FROM employee_scopes WHERE issuer=${row}.issuer AND tenant=${row}.tenant
      AND company=${row}.organization)`;
    const target = `'group:'||${row}.group_id`;
    const empty = `NOT EXISTS (SELECT 1 FROM vault_organization_members WHERE issuer=${row}.issuer
      AND tenant=${row}.tenant AND organization=${row}.organization AND group_id=${row}.group_id)`;
    db.exec(`
      CREATE TRIGGER IF NOT EXISTS employee_group_${event} AFTER ${event} ON vault_organization_members BEGIN
        UPDATE employee_items SET generation=generation+1, rotate=${event === "INSERT" ? "rotate" : "1"},
          holder=CASE WHEN holder=${target} AND ${empty} THEN NULL ELSE holder END
          WHERE scope=${scope} AND (holder=${target} OR id IN
            (SELECT id FROM employee_grants WHERE scope=${scope} AND recipient=${target}));
        DELETE FROM employee_grants WHERE scope=${scope} AND recipient=${target} AND ${empty};
      END;
    `);
  }
  db.exec(`CREATE TRIGGER IF NOT EXISTS employee_notice_membership_exit
    AFTER DELETE ON vault_organization_members BEGIN
      DELETE FROM employee_notice_choices WHERE subject=OLD.subject AND scope IN
        (SELECT scope FROM employee_scopes WHERE issuer=OLD.issuer AND tenant=OLD.tenant
          AND company=OLD.organization);
      DELETE FROM employee_notice_deliveries WHERE subject=OLD.subject AND scope IN
        (SELECT scope FROM employee_scopes WHERE issuer=OLD.issuer AND tenant=OLD.tenant
          AND company=OLD.organization);
    END;`);
}

export const employeeTables = [
  "employee_scopes", "employee_items", "employee_history", "employee_grants", "employee_departures", "employee_events",
];
export const employeeIncidentTables = ["employee_incidents", "employee_incident_revisions"];
