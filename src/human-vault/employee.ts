import { createHash, createHmac, randomBytes, randomUUID } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { UUID_PATTERN } from "../api/http.ts";
import { Problem } from "../api/problems.ts";
import { envelope, loginSummary, recoveryDescriptor, releaseIncidentKey, releaseKey,
  releaseEmployeeCoverageKey, releaseEmployeeNoticeChoiceKey, releaseEmployeeNoticeDeliveryKey,
  requireRetainedKeys } from "./company-keys.ts";
import type { Company } from "./company-keys.ts";
import { isOrganizationId } from "./organizations.ts";
import type { Actor } from "./store.ts";
import { requireScheduledBreachPolicy } from "./scheduled-breach-guard.ts";

type Body = Record<string, unknown>;
type Item = { id: string; creator: string; holder: string | null; generation: number; revision: number; rotate: number };
type Grant = { recipient: string; role: "viewer" | "editor" };
type Incident = { item: string; id: string; version: number; sealed: string; key_id: string; kid: string };
export type EmployeeAccess = {
  actor: Actor; company: Company; assuranceUntil: number; handle: string;
  current: () => void;
  eligible: (subject: string) => boolean;
};
const hash = (value: unknown) => createHash("sha256").update(JSON.stringify(value)).digest("base64url");
const scopeId = (actor: Actor, company: string) => hash([actor.issuer, actor.tenant, company]);
const reasons = new Set(["lost-device", "departure", "continuity", "incident"]);
const isId = (v: unknown): v is string => typeof v === "string" && UUID_PATTERN.test(v);
const privileged = new Set(["inventory", "recover", "preview", "transfer", "depart",
  "incidentindex", "incidentrecover"]);
const fields: Record<string, string[]> = {
  unlock: [], list: [], inventory: ["reason"], depart: ["reason", "subject"],
  summary: ["item", "generation"],
  confirm: ["item", "generation", "audience", "sealed"],
  save: ["item", "generation", "sealed"], read: ["item", "generation", "revision"],
  recover: ["item", "generation", "revision", "reason"],
  grant: ["item", "generation", "recipient", "role"],
  preview: ["item", "generation", "recipient", "reason"],
  transfer: ["item", "generation", "recipient", "reason", "proof", "operation"],
  incidentlist: [], incidentindex: ["reason"],
  incidentwrite: ["item", "generation", "case", "expectedVersion", "expectedItemRevision", "audience", "sealed"],
  incidentpage: ["item", "generation", "case", "after"],
  incidentrecover: ["item", "generation", "case", "version", "reason"],
  coveragescope: [], coverage: [], coveragehead: [],
  coveragewrite: ["expectedVersion", "inventoryDigest", "sealed"],
  noticechoice: [], noticewrite: ["expectedVersion", "sealed"],
  noticedelivery: [], deliverywrite: ["expectedVersion", "sealed"],
};

function validate(action: string, body: Body) {
  const expected = fields[action];
  const guarded = Object.hasOwn(body, "expectedMonitoringVersion");
  if (guarded && action !== "incidentwrite" && action !== "coveragewrite" &&
      action !== "noticewrite" && action !== "deliverywrite") throw new Problem(400);
  if (expected?.length !== Object.keys(body).length - Number(guarded) ||
      !expected.every(key => Object.hasOwn(body, key))) throw new Problem(400);
  if (guarded && (typeof body.expectedMonitoringVersion !== "number" ||
      !Number.isSafeInteger(body.expectedMonitoringVersion) ||
      body.expectedMonitoringVersion < 1 || body.expectedMonitoringVersion >= 1_000_000)) {
    throw new Problem(400);
  }
  if (privileged.has(action) && (typeof body.reason !== "string" || !reasons.has(body.reason))) throw new Problem(403);
  if (expected.includes("item") && (!isId(body.item) || !Number.isSafeInteger(body.generation))) throw new Problem(400);
}

export function employeeVaults(db: DatabaseSync, clock: () => number, atomic: <T>(f: () => T) => T) {
  const previewKey = randomBytes(32);
  function departed(actor: Actor, company: string) {
    return Boolean(db.prepare("SELECT 1 FROM employee_departures WHERE scope=? AND subject=?")
      .get(scopeId(actor, company), actor.subject));
  }

  function request(access: EmployeeAccess, action: string, body: Body) {
    if (!Object.hasOwn(fields, action)) throw new Problem(400);
    const { actor, company, eligible } = access;
    const scope = scopeId(actor, company.id);
    const principal = hash([scope, actor.subject]);
    const isSuperAdmin = () => company.superAdmins.includes(actor.subject);
    const reason = typeof body.reason === "string" && reasons.has(body.reason) ? body.reason : null;
    const event = db.prepare("INSERT INTO employee_events VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)");
    const audit = (outcome: string, item?: Item, recipient?: string, operation?: string, receipt?: string) => {
      event.run(randomUUID(), clock(), scope, principal, action, reason, item?.id ?? (isId(body.item) ? body.item : null),
        item?.revision ?? null, item?.holder ? hash([scope, item.holder]) : null,
        recipient ? hash([scope, recipient]) : null, outcome, operation ?? null, receipt ?? null);
    };

    function member(subject: string) {
      return eligible(subject) && !departed({ ...actor, subject }, company.id);
    }

    function authorize() {
      access.current();
      if (company.tenant !== actor.tenant || !member(actor.subject) || !Number.isFinite(access.assuranceUntil) ||
          access.assuranceUntil <= clock() || (privileged.has(action) && (!isSuperAdmin() || !reason))) throw new Problem(403);
    }

    const audienceCache = new Map<string, string[]>();
    function members(recipient: string | null): string[] {
      if (!recipient) return [];
      const cached = audienceCache.get(recipient);
      if (cached) return cached;
      const result = resolveMembers(recipient);
      audienceCache.set(recipient, result);
      return result;
    }

    function resolveMembers(recipient: string): string[] {
      if (recipient.startsWith("user:")) {
        const subject = recipient.slice(5);
        return member(subject) ? [subject] : [];
      }
      if (!recipient.startsWith("group:") || !isOrganizationId(recipient.slice(6))) return [];
      const rows = db.prepare(`SELECT subject FROM vault_organization_members
        WHERE issuer=? AND tenant=? AND organization=? AND group_id=? ORDER BY subject`)
        .all(actor.issuer, actor.tenant, company.id, recipient.slice(6));
      return rows.map(row => String(row.subject)).filter(member);
    }

    const grants = (id: string) => db.prepare(
      "SELECT recipient, role FROM employee_grants WHERE scope=? AND id=? ORDER BY recipient"
    ).all(scope, id) as Grant[];

    function permissions(item: Item) {
      if (members(item.holder).includes(actor.subject)) return "custodian";
      const shares = grants(item.id).filter(g => members(g.recipient).includes(actor.subject));
      return shares.find(g => g.role === "editor")?.role ?? shares[0]?.role;
    }

    const get = (id: string) => db.prepare("SELECT * FROM employee_items WHERE scope=? AND id=?").get(scope, id) as Item | undefined;
    const all = () => db.prepare("SELECT * FROM employee_items WHERE scope=? ORDER BY id").all(scope) as Item[];
    const revise = (id: string, holder: string | null) => {
      db.prepare("UPDATE employee_items SET holder=?, generation=generation+1, rotate=1 WHERE scope=? AND id=?")
        .run(holder, scope, id);
    };

    // Queue orphaned work without moving or re-encrypting its history.
    function reconcile() {
      for (const item of all()) {
        const orphaned = item.holder && !members(item.holder).length;
        const expired = grants(item.id).filter(g => !members(g.recipient).length);
        if (!orphaned && !expired.length) continue;
        for (const grant of expired) {
          db.prepare("DELETE FROM employee_grants WHERE scope=? AND id=? AND recipient=?").run(scope, item.id, grant.recipient);
        }
        revise(item.id, orphaned ? null : item.holder);
        audit(orphaned ? "queued" : "withdrawn", item);
      }
    }

    // Group membership can change without a revision or a grant edit.
    // Bind the review to the effective audience without sending the roster.
    function sharing(item: Item) {
      const recipients = [
        { recipient: item.holder, role: "custodian" }, ...grants(item.id),
      ].map(grant => ({ ...grant, members: members(grant.recipient) }));
      const audience = createHmac("sha256", previewKey)
        .update(JSON.stringify(["employee-review", scope, principal, access.handle, item.id, item.generation, recipients]))
        .digest("base64url");
      return { audience, readers: new Set(recipients.flatMap(row => row.members)).size };
    }

    function inventory() {
      reconcile();
      return all().flatMap(item => {
        const role = action === "inventory" ? "recovery" : permissions(item);
        if (!role) return [];
        return [{ id: item.id, revision: item.revision, generation: item.generation, role,
          ...(action === "list" ? sharing(item) : {}),
          rotate: Boolean(item.rotate), ...(role === "custodian" || role === "recovery"
            ? { creator: item.creator, holder: item.holder, grants: grants(item.id) } : {}) }];
      });
    }

    const incident = (id: string) => db.prepare("SELECT * FROM employee_incidents WHERE scope=? AND id=?")
      .get(scope, id) as Incident | undefined;
    const incidentRows = () => db.prepare("SELECT * FROM employee_incidents WHERE scope=? ORDER BY id")
      .all(scope) as Incident[];
    function retainedKids(kid: string) {
      const rows = db.prepare(`
        SELECT DISTINCT kid FROM (
          SELECT kid FROM employee_history WHERE scope=?
          UNION ALL SELECT kid FROM employee_incidents WHERE scope=?
          UNION ALL SELECT kid FROM employee_incident_revisions WHERE scope=?
          UNION ALL SELECT kid FROM employee_breach_coverage WHERE scope=?
          UNION ALL SELECT kid FROM employee_notice_choices WHERE scope=?
          UNION ALL SELECT kid FROM employee_notice_deliveries WHERE scope=?
        ) WHERE kid<>?
      `).all(scope, scope, scope, scope, scope, scope, kid);
      requireRetainedKeys(company, rows.map(row => String(row.kid)));
    }

    function incidentKey(row: Pick<Incident, "item" | "id" | "version" | "sealed">) {
      return releaseIncidentKey(company, scope, row.item, row.id, row.version,
        envelope(JSON.parse(row.sealed)));
    }

    function incidentList(recovery: boolean) {
      reconcile();
      const rows = incidentRows();
      if (recovery) {
        audit("indexed");
        return { cases: rows.map(row => ({ id: row.id, item: row.item, version: row.version })) };
      }
      const visible = rows.flatMap(row => {
        const item = get(row.item);
        return item && permissions(item) ? [{ id: row.id, item: row.item, version: row.version,
          sealed: envelope(JSON.parse(row.sealed)), key: incidentKey(row) }] : [];
      });
      audit("listed");
      return { cases: visible };
    }

    // This fingerprint follows only the caller's currently visible company
    // inventory, including effective group membership. It remains stable
    // across sign-ins and contains no saved hostname or credential.
    function coverageDigest() {
      reconcile();
      return hash([scope, principal, all().flatMap(item => {
        const role = permissions(item);
        if (!role) return [];
        return [[item.id, item.revision, item.generation, Boolean(item.rotate), role,
          item.holder, members(item.holder),
          grants(item.id).map(grant => [grant.recipient, grant.role, members(grant.recipient)])]];
      })]);
    }

    function coverageRead() {
      const digest = coverageDigest();
      const row = db.prepare(`SELECT version, inventory_digest, sealed FROM employee_breach_coverage
        WHERE scope=? AND principal=?`).get(scope, principal) as
        { version: number; inventory_digest: string; sealed: string } | undefined;
      audit("listed");
      if (!row) return null;
      if (row.inventory_digest !== digest) return { version: row.version, stale: true };
      const sealed = envelope(JSON.parse(row.sealed));
      return { version: row.version, digest, sealed,
        key: releaseEmployeeCoverageKey(company, scope, principal, row.version, digest, sealed) };
    }

    function coverageHead() {
      const digest = coverageDigest();
      const row = db.prepare(`SELECT version, inventory_digest FROM employee_breach_coverage
        WHERE scope=? AND principal=?`).get(scope, principal) as
        { version: number; inventory_digest: string } | undefined;
      const writable = all().flatMap(item => {
        const role = permissions(item);
        return role ? [role] : [];
      }).every(role => role === "editor" || role === "custodian");
      audit("listed");
      return { present: Boolean(row), current: Boolean(writable && row?.inventory_digest === digest),
        writable, version: row?.version ?? 0, digest };
    }

    function coverageWrite() {
      requireScheduledBreachPolicy(db, actor, body.expectedMonitoringVersion as number | undefined);
      const digest = coverageDigest();
      if (body.inventoryDigest !== digest || !Number.isSafeInteger(body.expectedVersion) ||
          (body.expectedVersion as number) < 0 || (body.expectedVersion as number) >= 1_000_000) {
        throw new Problem(409);
      }
      const row = db.prepare(`SELECT version FROM employee_breach_coverage WHERE scope=? AND principal=?`)
        .get(scope, principal) as { version: number } | undefined;
      if ((row?.version ?? 0) !== body.expectedVersion) throw new Problem(409);
      const sealed = envelope(body.sealed);
      if (sealed.kid !== company.keys[0]!.id) throw new Problem(409);
      retainedKids(sealed.kid);
      const version = (body.expectedVersion as number) + 1;
      const keyId = hash(releaseEmployeeCoverageKey(company, scope, principal, version, digest, sealed));
      for (const table of ["employee_history", "employee_incidents", "employee_incident_revisions",
        "employee_breach_coverage", "employee_notice_choices", "employee_notice_deliveries"]) {
        if (db.prepare(`SELECT 1 FROM ${table} WHERE key_id=?`).get(keyId)) throw new Problem(409);
      }
      db.prepare(`INSERT INTO employee_breach_coverage
        (scope,principal,version,inventory_digest,sealed,key_id,kid) VALUES (?,?,?,?,?,?,?)
        ON CONFLICT(scope,principal) DO UPDATE SET version=excluded.version,
          inventory_digest=excluded.inventory_digest, sealed=excluded.sealed,
          key_id=excluded.key_id, kid=excluded.kid`)
        .run(scope, principal, version, digest, JSON.stringify(sealed), keyId, sealed.kid);
      audit("saved");
      return { version };
    }

    function visibleWork() {
      reconcile();
      return all().some(item => Boolean(permissions(item)));
    }

    function noticeChoiceRead() {
      if (!visibleWork()) throw new Problem(403);
      const row = db.prepare(`SELECT version, sealed FROM employee_notice_choices
        WHERE scope=? AND principal=?`).get(scope, principal) as
        { version: number; sealed: string } | undefined;
      audit("listed");
      if (!row) return null;
      const sealed = envelope(JSON.parse(row.sealed));
      return { version: row.version, sealed,
        key: releaseEmployeeNoticeChoiceKey(company, scope, principal, row.version, sealed) };
    }

    function noticeChoiceWrite() {
      requireScheduledBreachPolicy(db, actor, body.expectedMonitoringVersion as number | undefined);
      if (!visibleWork()) throw new Problem(403);
      if (!Number.isSafeInteger(body.expectedVersion) || (body.expectedVersion as number) < 0 ||
          (body.expectedVersion as number) >= 1_000_000) throw new Problem(409);
      const row = db.prepare(`SELECT version FROM employee_notice_choices WHERE scope=? AND principal=?`)
        .get(scope, principal) as { version: number } | undefined;
      if ((row?.version ?? 0) !== body.expectedVersion) throw new Problem(409);
      const sealed = envelope(body.sealed);
      if (sealed.kid !== company.keys[0]!.id) throw new Problem(409);
      retainedKids(sealed.kid);
      const version = (body.expectedVersion as number) + 1;
      const keyId = hash(releaseEmployeeNoticeChoiceKey(company, scope, principal, version, sealed));
      for (const table of ["employee_history", "employee_incidents", "employee_incident_revisions",
        "employee_breach_coverage", "employee_notice_choices", "employee_notice_deliveries"]) {
        if (db.prepare(`SELECT 1 FROM ${table} WHERE key_id=?`).get(keyId)) throw new Problem(409);
      }
      db.prepare(`INSERT INTO employee_notice_choices
        (scope,principal,subject,version,sealed,key_id,kid) VALUES (?,?,?,?,?,?,?)
        ON CONFLICT(scope,principal) DO UPDATE SET version=excluded.version,
          sealed=excluded.sealed, key_id=excluded.key_id, kid=excluded.kid`)
        .run(scope, principal, actor.subject, version, JSON.stringify(sealed), keyId, sealed.kid);
      audit("saved");
      return { version };
    }

    function noticeDeliveryRead() {
      if (!visibleWork()) throw new Problem(403);
      const row = db.prepare(`SELECT version, sealed FROM employee_notice_deliveries
        WHERE scope=? AND principal=?`).get(scope, principal) as
        { version: number; sealed: string } | undefined;
      audit("listed");
      if (!row) return null;
      const sealed = envelope(JSON.parse(row.sealed));
      return { version: row.version, sealed,
        key: releaseEmployeeNoticeDeliveryKey(company, scope, principal, row.version, sealed) };
    }

    function noticeDeliveryWrite() {
      requireScheduledBreachPolicy(db, actor, body.expectedMonitoringVersion as number | undefined);
      if (!visibleWork()) throw new Problem(403);
      if (!Number.isSafeInteger(body.expectedVersion) || (body.expectedVersion as number) < 0 ||
          (body.expectedVersion as number) >= 1_000_000) throw new Problem(409);
      const row = db.prepare(`SELECT version FROM employee_notice_deliveries
        WHERE scope=? AND principal=?`).get(scope, principal) as { version: number } | undefined;
      if ((row?.version ?? 0) !== body.expectedVersion) throw new Problem(409);
      const sealed = envelope(body.sealed);
      if (sealed.kid !== company.keys[0]!.id) throw new Problem(409);
      retainedKids(sealed.kid);
      const version = (body.expectedVersion as number) + 1;
      const keyId = hash(releaseEmployeeNoticeDeliveryKey(company, scope, principal, version, sealed));
      for (const table of ["employee_history", "employee_incidents", "employee_incident_revisions",
        "employee_breach_coverage", "employee_notice_choices", "employee_notice_deliveries"]) {
        if (db.prepare(`SELECT 1 FROM ${table} WHERE key_id=?`).get(keyId)) throw new Problem(409);
      }
      db.prepare(`INSERT INTO employee_notice_deliveries
        (scope,principal,subject,version,sealed,key_id,kid) VALUES (?,?,?,?,?,?,?)
        ON CONFLICT(scope,principal) DO UPDATE SET version=excluded.version,
          sealed=excluded.sealed, key_id=excluded.key_id, kid=excluded.kid`)
        .run(scope, principal, actor.subject, version, JSON.stringify(sealed), keyId, sealed.kid);
      audit("saved");
      return { version };
    }

    function incidentItem() {
      if (!isId(body.case)) throw new Problem(400);
      const item = get(body.item as string);
      if (!item) throw new Problem(403);
      if (item.generation !== body.generation) throw new Problem(409);
      const row = incident(body.case);
      if (row && row.item !== item.id) throw new Problem(409);
      return { item, row };
    }

    function incidentWrite() {
      requireScheduledBreachPolicy(db, actor, body.expectedMonitoringVersion as number | undefined);
      reconcile();
      const { item, row } = incidentItem();
      if (!["editor", "custodian"].includes(permissions(item) ?? "")) throw new Problem(403);
      if (!Number.isSafeInteger(body.expectedVersion) || (body.expectedVersion as number) < 0 ||
          (body.expectedVersion as number) >= 1_000_000 ||
          body.expectedItemRevision !== item.revision || body.audience !== sharing(item).audience ||
          (row?.version ?? 0) !== body.expectedVersion) throw new Problem(409);
      if (!row && incidentRows().length >= 128) throw new Problem(409);
      const version = (body.expectedVersion as number) + 1;
      const sealed = envelope(body.sealed);
      if (sealed.kid !== company.keys[0]!.id) throw new Problem(409);
      retainedKids(sealed.kid);
      const keyId = hash(releaseIncidentKey(company, scope, item.id, body.case as string, version,
        sealed, item.revision));
      for (const table of ["employee_history", "employee_incidents", "employee_incident_revisions",
        "employee_notice_choices", "employee_notice_deliveries"]) {
        if (db.prepare(`SELECT 1 FROM ${table} WHERE key_id=?`).get(keyId)) throw new Problem(409);
      }
      if (row) db.prepare(`
        INSERT INTO employee_incident_revisions (scope,item,id,version,sealed,key_id,kid)
        VALUES (?,?,?,?,?,?,?)
      `).run(scope, item.id, row.id, row.version, row.sealed, row.key_id, row.kid);
      db.prepare(`
        INSERT INTO employee_incidents (scope,item,id,version,sealed,key_id,kid) VALUES (?,?,?,?,?,?,?)
        ON CONFLICT(scope,id) DO UPDATE SET version=excluded.version, sealed=excluded.sealed,
          key_id=excluded.key_id, kid=excluded.kid
      `).run(scope, item.id, body.case as string, version, JSON.stringify(sealed), keyId, sealed.kid);
      audit("saved", item);
      return { version };
    }

    function incidentRead(recovery: boolean) {
      reconcile();
      const { item, row } = incidentItem();
      if (!row || (!recovery && !permissions(item))) throw new Problem(403);
      if (recovery) {
        if (!Number.isSafeInteger(body.version) || (body.version as number) < 1) throw new Problem(400);
        const requested = body.version === row.version ? row : db.prepare(`
          SELECT * FROM employee_incident_revisions WHERE scope=? AND id=? AND version=?
        `).get(scope, row.id, body.version as number) as Incident | undefined;
        if (!requested) throw new Problem(409);
        const result = { item: item.id, id: row.id, version: requested.version,
          sealed: envelope(JSON.parse(requested.sealed)), key: incidentKey(requested) };
        audit("released", item);
        return result;
      }
      if (!Number.isSafeInteger(body.after) || (body.after as number) < 0) throw new Problem(400);
      const rows = db.prepare(`
        SELECT * FROM employee_incident_revisions
        WHERE scope=? AND id=? AND version>? ORDER BY version LIMIT 51
      `).all(scope, row.id, body.after as number) as Incident[];
      const revisions = rows.slice(0, 50).map(previous => ({ version: previous.version,
        sealed: envelope(JSON.parse(previous.sealed)), key: incidentKey(previous) }));
      audit("released", item);
      return { revisions, hasMore: rows.length > 50 };
    }

    function save(id: string, existing?: Item) {
      const revision = (existing?.revision ?? 0) + 1;
      if (existing && !["editor", "custodian"].includes(permissions(existing) ?? "")) throw new Problem(403);
      if (revision > 100 || (!existing && all().length >= 1000)) throw new Problem(409);
      if (!company.superAdmins.some(member)) throw new Problem(503);
      const sealed = envelope(body.sealed);
      if (sealed.kid !== company.keys[0]!.id) throw new Problem(409);
      retainedKids(sealed.kid);
      const keyId = hash(releaseKey(company, scope, id, revision, sealed));
      if (db.prepare("SELECT 1 FROM employee_history WHERE key_id=?").get(keyId) ||
          db.prepare("SELECT 1 FROM employee_notice_choices WHERE key_id=?").get(keyId) ||
          db.prepare("SELECT 1 FROM employee_notice_deliveries WHERE key_id=?").get(keyId)) throw new Problem(409);
      if (existing) {
        db.prepare("UPDATE employee_items SET revision=?, generation=generation+1 WHERE scope=? AND id=?")
          .run(revision, scope, id);
      } else {
        db.prepare("INSERT OR IGNORE INTO employee_scopes VALUES (?,?,?,?)").run(scope, actor.issuer, actor.tenant, company.id);
        db.prepare("INSERT INTO employee_items VALUES (?,?,?,?,1,1,0)")
          .run(scope, id, actor.subject, "user:" + actor.subject);
      }
      db.prepare("INSERT INTO employee_history VALUES (?,?,?,?,?,?)").run(scope, id, revision, JSON.stringify(sealed), keyId, sealed.kid);
      audit("saved", get(id));
      return { revision };
    }

    function disclose(item: Item) {
      if (action === "read" && !permissions(item)) throw new Problem(403);
      const revision = action === "summary" ? item.revision : body.revision;
      if (typeof revision !== "number" || !Number.isSafeInteger(revision)) throw new Problem(400);
      const row = db.prepare("SELECT envelope FROM employee_history WHERE scope=? AND id=? AND revision=?")
        .get(scope, item.id, revision);
      if (!row) throw new Problem(409);
      const sealed = envelope(JSON.parse(String(row.envelope)));
      if (action === "summary") {
        const metadata = loginSummary(company, scope, item.id, revision, sealed);
        audit("summarized", item);
        return metadata;
      }
      const key = releaseKey(company, scope, item.id, revision, sealed);
      audit("released", { ...item, revision });
      return { sealed, key };
    }

    function grant(item: Item, recipient: string) {
      if (permissions(item) !== "custodian") throw new Problem(403);
      const role = body.role;
      if (role === "remove") {
        const affected = members(recipient);
        const removed = db.prepare("DELETE FROM employee_grants WHERE scope=? AND id=? AND recipient=?")
          .run(scope, item.id, recipient);
        if (!removed.changes) throw new Problem(409);
        for (const subject of affected) {
          db.prepare("DELETE FROM employee_notice_choices WHERE scope=? AND subject=?").run(scope, subject);
          db.prepare("DELETE FROM employee_notice_deliveries WHERE scope=? AND subject=?").run(scope, subject);
        }
      } else {
        if (role !== "viewer" && role !== "editor") throw new Problem(400);
        if (!members(recipient).length) throw new Problem(403);
        db.prepare(`INSERT INTO employee_grants VALUES (?,?,?,?)
          ON CONFLICT(scope,id,recipient) DO UPDATE SET role=excluded.role`).run(scope, item.id, recipient, role);
      }
      db.prepare(`UPDATE employee_items SET generation=generation+1, rotate=CASE WHEN ? THEN 1 ELSE rotate END
        WHERE scope=? AND id=?`).run(Number(role === "remove"), scope, item.id);
      audit("granted-" + role, item, recipient);
      return {};
    }

    function transfer(item: Item, recipient: string) {
      const audience = members(recipient);
      if (!audience.length || recipient === item.holder) throw new Problem(403);
      const retained = grants(item.id).filter(g => members(g.recipient).length);
      const proof = createHmac("sha256", previewKey).update(JSON.stringify([
        access.handle, principal, scope, item, reason, recipient, audience, members(item.holder),
        retained.map(g => [g, members(g.recipient)]),
      ])).digest("base64url");
      if (action === "preview") {
        audit("previewed", item, recipient);
        return { proof, previous: item.holder, recipient, audience, retained };
      }
      if (!isId(body.operation) || body.proof !== proof) throw new Problem(409);
      // No item key or plaintext is released in a custody change.
      const previous = members(item.holder);
      revise(item.id, recipient);
      for (const subject of previous) {
        db.prepare("DELETE FROM employee_notice_choices WHERE scope=? AND subject=?").run(scope, subject);
        db.prepare("DELETE FROM employee_notice_deliveries WHERE scope=? AND subject=?").run(scope, subject);
      }
      audit("transferred", item, recipient, body.operation, transferReceipt());
      return { transferred: true };
    }

    function transferReceipt() {
      return hash([principal, body.item, body.generation, reason, body.recipient, body.proof, body.operation]);
    }

    function unlock() {
      const superAdmin = isSuperAdmin();
      try {
        return { ...recoveryDescriptor(company, scope), principal, superAdmin };
      } catch (error) {
        // Removing access must not require the unavailable encryption key.
        if (!superAdmin) throw error;
        return { scope, principal, superAdmin, unavailable: true };
      }
    }

    function depart(subject: unknown) {
      if (typeof subject !== "string" || subject === actor.subject || !member(subject)) throw new Problem(403);
      for (const item of all()) {
        const affected = [item.holder, ...grants(item.id).map(g => g.recipient)];
        if (affected.some(target => members(target).includes(subject))) revise(item.id, item.holder);
      }
      db.prepare("INSERT INTO employee_departures VALUES (?,?)").run(scope, subject);
      db.prepare("DELETE FROM employee_notice_choices WHERE scope=? AND subject=?").run(scope, subject);
      db.prepare("DELETE FROM employee_notice_deliveries WHERE scope=? AND subject=?").run(scope, subject);
      db.prepare("DELETE FROM vault_organization_members WHERE issuer=? AND tenant=? AND organization=? AND subject=?")
        .run(actor.issuer, actor.tenant, company.id, subject);
      audienceCache.clear();
      reconcile();
      audit("departed", undefined, "user:" + subject);
      return {};
    }

    function alreadyTransferred() {
      if (!isId(body.operation)) return false;
      const prior = db.prepare("SELECT receipt FROM employee_events WHERE scope=? AND operation=?").get(scope, body.operation);
      if (!prior) return false;
      if (prior.receipt !== transferReceipt()) throw new Problem(409);
      return true;
    }

    function applyItem() {
      const id = body.item as string;
      const item = get(id);
      if (item && !privileged.has(action) && !permissions(item)) throw new Problem(403);
      if (body.generation !== (item?.generation ?? 0)) throw new Problem(409);
      if (action === "confirm") {
        if (body.audience !== (item ? sharing(item).audience : null)) throw new Problem(409);
        return save(id, item);
      }
      if (action === "save") return save(id, item);
      if (!item) throw new Problem(403);
      if (action === "read" || action === "recover" || action === "summary") return disclose(item);
      if (typeof body.recipient !== "string" || body.recipient.length > 2053) throw new Problem(400);
      return action === "grant" ? grant(item, body.recipient) : transfer(item, body.recipient);
    }

    function apply() {
      if (action === "unlock") return unlock();
      if (action === "list" || action === "inventory") return { items: inventory() };
      if (action === "incidentlist" || action === "incidentindex") return incidentList(action === "incidentindex");
      if (action === "incidentwrite") return incidentWrite();
      if (action === "incidentpage" || action === "incidentrecover") return incidentRead(action === "incidentrecover");
      if (action === "coveragescope") return { digest: coverageDigest() };
      if (action === "coverage") return coverageRead();
      if (action === "coveragehead") return coverageHead();
      if (action === "coveragewrite") return coverageWrite();
      if (action === "noticechoice") return noticeChoiceRead();
      if (action === "noticewrite") return noticeChoiceWrite();
      if (action === "noticedelivery") return noticeDeliveryRead();
      if (action === "deliverywrite") return noticeDeliveryWrite();
      if (action === "depart") return depart(body.subject);
      if (action === "transfer" && alreadyTransferred()) return { transferred: true };
      return applyItem();
    }

    try {
      return atomic(() => {
        validate(action, body);
        authorize();
        if (privileged.has(action)) audit("authorized");
        const result = apply();
        authorize();
        if (action === "inventory" || action === "unlock") audit("completed");
        return result;
      });
    } catch (error) {
      audit("denied");
      throw error;
    }
  }
  return { request, departed };
}
