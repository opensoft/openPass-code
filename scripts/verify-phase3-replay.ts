import { createHash } from "node:crypto";
import { existsSync, lstatSync, readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { isDeepStrictEqual } from "node:util";
import { configuredPath } from "../src/config/protected-file.ts";
import { PILOT_TRUST, STAGING_DESTINATION, STAGING_OPERATION } from "../src/staging/profile.ts";

type Seal = { path: string; sha256: string };

function requireMatch(ok: unknown, reason: string): asserts ok {
  if (!ok) throw new Error(reason);
}

function checkSeal({ path, sha256 }: Seal) {
  requireMatch(lstatSync(configuredPath(path)).isFile()
    && !existsSync(path + "-journal")
    && (!existsSync(path + "-wal") || lstatSync(path + "-wal").size === 0)
    && createHash("sha256").update(readFileSync(path)).digest("hex") === sha256, "snapshot-seal");
}

type Row = Record<string, import("node:sqlite").SQLOutputValue>;

function checkUses(uses: Row[], audit: Row[]) {
  const events = audit.filter(e => e.action === "use" && e.outcome !== "denied");
  requireMatch(events.length === 2 * uses.length, "use-count");
  for (const use of uses) {
    const pair = events.filter(e => e.tenant === use.tenant && e.request_id === use.request_id);
    requireMatch(pair.length === 2 && pair[0]?.outcome === "admitted" && pair[1]?.outcome === use.state
      && pair.every(e => e.item_id === use.item_id && e.grant_id === use.grant_id
        && e.actor === use.actor && e.version_id === use.version), "use-journal");
  }
}

// Check the original authorization, even when the terminal event follows a stop.
function checkAdmission(event: Row, grant: Row, version: string | undefined) {
  requireMatch(event.tenant === grant.tenant && event.item_id === grant.item_id
    && event.grant_id === grant.id && event.actor === grant.holder, "admission-holder");
  requireMatch(event.version_id === version, "admission-version");
  requireMatch(Date.parse(String(event.occurred_at)) < Date.parse(String(grant.expires_at)), "admission-expiry");
}

function checkAdmissions(audit: Row[], item: Row, grant: Row, versions: Row[]) {
  const pending = new Set(versions.map(row => row.id));
  let active: string | undefined;
  let assigned = false;
  for (const event of audit) {
    if (event.action === "use") {
      if (event.outcome === "admitted") {
        requireMatch(assigned, "admission-without-assignment");
        checkAdmission(event, grant, active);
      }
      continue;
    }
    if (event.outcome !== "succeeded") continue;
    requireMatch(event.tenant === item.tenant && event.item_id === item.id, "history-scope");
    switch (event.action) {
      case "enroll":
      case "rotate":
        requireMatch(event.action === (active === undefined ? "enroll" : "rotate")
          && typeof event.version_id === "string" && pending.has(event.version_id), "activation-history");
        active = event.version_id;
        pending.delete(active);
        break;
      case "assign":
        requireMatch(active !== undefined && event.grant_id === grant.id, "assignment-record");
        assigned = true;
        break;
      case "revoke":
      case "disable":
        assigned = false;
        break;
      default:
        throw new Error("unexpected-action");
    }
  }
  requireMatch(pending.size === 0 && active === item.version, "activation-history");
}

function inspect(seal: Seal) {
  checkSeal(seal);
  const db = new DatabaseSync(seal.path, { readOnly: true });
  try {
    db.exec("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; BEGIN");
    requireMatch(db.prepare("PRAGMA integrity_check").get()?.integrity_check === "ok"
      && !db.prepare("PRAGMA foreign_key_check").get(), "snapshot-integrity");
    const target = db.prepare("SELECT * FROM connector_binding WHERE singleton=1").get();
    requireMatch(target?.operation === STAGING_OPERATION && target.destination === STAGING_DESTINATION,
      "connector-scope");
    const items = db.prepare("SELECT tenant,id,name,version,state FROM items").all();
    const grants = db.prepare("SELECT * FROM grants").all();
    const item = items[0], grant = grants[0];
    requireMatch(items.length === 1 && grants.length === 1 && item && grant
      && grant.tenant === item.tenant && grant.item_id === item.id, "assignment-scope");
    const feed = db.prepare("SELECT * FROM phase2_grant_watermark WHERE singleton=1").get();
    requireMatch(feed && feed.revision === 1 && typeof feed.authority === "string", "issuer-revision");
    const authority = JSON.parse(feed.authority);
    requireMatch(Array.isArray(authority) && authority.length === 5 && authority[0] === PILOT_TRUST.grantIssuer
      && authority[1] === grant.holder && authority[3] === item.tenant && authority[4] === grant.composition,
      "issuer-scope");
    const versions = db.prepare("SELECT * FROM versions ORDER BY id").all();
    requireMatch(versions.some(v => v.id === item.version)
      && versions.every(v => v.state === (v.id === item.version ? "active" : "retired")
        && typeof v.backend_version === "string" && /^[a-f0-9]{32}$/i.test(v.backend_version))
      && new Set(versions.map(v => v.backend_version)).size === versions.length, "custody-version");
    const uses = db.prepare("SELECT * FROM uses ORDER BY request_id").all();
    requireMatch(uses.every(u => u.state === "succeeded" || u.state === "failed"), "unresolved-use");
    const audit = db.prepare("SELECT * FROM audit ORDER BY seq").all();
    requireMatch(audit.length && audit.every((event, index) => event.seq === index + 1), "audit-sequence");
    checkUses(uses, audit);
    checkAdmissions(audit, item, grant, versions);
    return { item, grant, feed, versions, uses, audit };
  } finally {
    db.close();
    checkSeal(seal);
  }
}

type Snapshot = ReturnType<typeof inspect>;

function checkStop(before: Snapshot, after: Snapshot, replay: boolean) {
  requireMatch(isDeepStrictEqual(after.audit.slice(0, before.audit.length), before.audit), "audit-prefix");
  requireMatch(isDeepStrictEqual({ ...after.item }, { ...before.item, state: "disabled" })
    && isDeepStrictEqual({ ...after.grant }, { ...before.grant, state: "revoked" }), "stop-state");
  requireMatch(isDeepStrictEqual(after.versions, before.versions), "custody-changed");
  requireMatch(after.feed.authority === before.feed.authority && after.feed.digest === before.feed.digest
    && Number(after.feed.observed_at) >= Number(before.feed.observed_at), "issuer-changed");
  const suffix = after.audit.slice(before.audit.length);
  const changes = suffix.filter(row => row.action !== "use");
  const [revoke, disable] = changes;
  requireMatch(changes.length === 2 && revoke?.action === "revoke" && revoke.grant_id === before.grant.id
    && disable?.action === "disable" && disable.grant_id === null
    && changes.every(row => row.outcome === "succeeded" && row.tenant === before.item.tenant
      && row.item_id === before.item.id && row.actor === revoke.actor), "stop-events");
  // A read admitted before the original stop can drain. The restored route must stay closed.
  const cutoff = replay ? before.audit.length : Number(revoke.seq);
  requireMatch(!suffix.some(row => Number(row.seq) > cutoff && row.action === "use" && row.outcome === "admitted"),
    "late-admission");
  if (replay) requireMatch(isDeepStrictEqual(after.uses, before.uses), "replay-use");
  return changes;
}

// Compare three sealed, consistent SQLite backups while the upstream issuer is still active.
export function verifyPilotReplay(backup: Seal, stopped: Seal, restored: Seal) {
  const before = inspect(backup);
  requireMatch(before.item.state === "active" && before.grant.state === "active", "inactive-backup");
  const assigned = before.audit.filter(row => row.action === "assign" && row.outcome === "succeeded");
  requireMatch(assigned.length === 1 && assigned[0]?.tenant === before.item.tenant
    && assigned[0]?.item_id === before.item.id && assigned[0]?.grant_id === before.grant.id, "assignment-record");
  const original = inspect(stopped);
  const expected = checkStop(before, original, false);
  requireMatch(expected[0]?.actor === assigned[0]?.actor, "operator-changed");
  const replay = checkStop(before, inspect(restored), true);
  const originalIds = new Set(original.audit.map(row => row.event_id));
  requireMatch(replay.every(row => !originalIds.has(row.event_id) && row.actor === expected[0]?.actor),
    "independent-replay");
  return { status: "stop-replayed", checkpoint: before.audit.length, revocations: 1, disables: 1 };
}

if (import.meta.main) {
  try {
    const args = process.argv.slice(2);
    if (args.length !== 6) throw new Error("arguments");
    const seal = (i: number) => ({ path: args[i]!, sha256: args[i + 1]! });
    console.log(JSON.stringify(verifyPilotReplay(seal(0), seal(2), seal(4))));
  } catch {
    process.stderr.write("Could not verify the protected pilot stop and replay. Keep admissions closed.\n");
    process.exitCode = 1;
  }
}
