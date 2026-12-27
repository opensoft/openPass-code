import { DatabaseSync } from "node:sqlite";
import { configuredPath } from "../config/protected-file.ts";
import { isMachineToken } from "./machine-credentials.ts";
import { activityCountsSql } from "./reporting.ts";
import { isOrganizationId } from "./organizations.ts";

const applicationId = 0x4f504556; // OPEV
const idPattern = /^[0-9a-f]{32}$/;
const actions = new Map([
  ["organization", new Set(["create_group", "add_member", "remove_member", "set_vault_policy"])],
  ["directory", new Set(["reconcile_user", "suspend_user"])],
  ["shared_vault", new Set(["open_shared_vault", "list_shared_members", "list_shared_items", "write_shared_item",
    "set_shared_member", "remove_shared_member"])],
]);
const pageKeys = ["events", "nextCursor", "hasMore"] as const;
const eventKeys = ["id", "at", "category", "action", "outcome"] as const;
type Event = Record<(typeof eventKeys)[number], string>;
type Page = { events: Event[]; nextCursor: string | null; hasMore: boolean };
type Options = { endpoint: string; token: string; database: string; reportDay?: string; pageSize?: number; fetch?: typeof fetch };

export class EventCollectorError extends Error {}

function eventEndpoint(input: string) {
  const url = URL.parse(input);
  const match = url && /^\/v1\/events\/([^/]+)$/.exec(url.pathname);
  if (!url || url.protocol !== "https:" || url.username || url.password || url.search || url.hash ||
      !isOrganizationId(match?.[1])) {
    throw new EventCollectorError("Use the exact HTTPS event feed URL without credentials or query parameters.");
  }
  return url;
}

function hasFields<K extends string>(value: unknown, fields: readonly K[]): value is Record<K, unknown> {
  return Boolean(value && typeof value === "object" && Object.keys(value).length === fields.length &&
    fields.every(field => Object.hasOwn(value, field)));
}

function isEvent(value: unknown): value is Event {
  if (!hasFields(value, eventKeys) || typeof value.id !== "string" || !idPattern.test(value.id) ||
      typeof value.at !== "string" || typeof value.category !== "string" ||
      typeof value.action !== "string" || typeof value.outcome !== "string") return false;
  const time = Date.parse(value.at);
  if (!Number.isFinite(time) || new Date(time).toISOString() !== value.at ||
      !actions.get(value.category)?.has(value.action)) return false;
  return value.outcome === "succeeded" ||
    (value.category === "shared_vault" && ["conflict", "denied"].includes(value.outcome));
}

async function poll(fetchPage: typeof fetch, endpoint: URL, token: string, after: string | null, limit: number): Promise<Page> {
  const url = new URL(endpoint);
  url.searchParams.set("limit", String(limit));
  if (after !== null) url.searchParams.set("after", after);
  const response = await fetchPage(url, {
    headers: { Authorization: "Bearer " + token, Accept: "application/json" },
    cache: "no-store", redirect: "error", signal: AbortSignal.timeout(10_000),
  }).catch(() => { throw new EventCollectorError("Event feed is unavailable. Retry from the saved checkpoint."); });
  if (response.status === 409) {
    throw new EventCollectorError("The feed no longer recognizes the saved checkpoint. Reconcile the available history before resuming.");
  }
  if (!response.ok) throw new EventCollectorError("Event feed refused the request. Check the subscriber configuration.");

  const page: unknown = await response.json().catch(() => null);
  if (!hasFields(page, pageKeys) || !Array.isArray(page.events) || page.events.length > limit ||
      !page.events.every(isEvent) || typeof page.hasMore !== "boolean" ||
      page.nextCursor !== (page.events.at(-1)?.id ?? after) ||
      (page.hasMore && !page.events.length) || page.events.some(event => event.id === after) ||
      new Set(page.events.map(event => event.id)).size !== page.events.length) {
    throw new EventCollectorError("Event feed returned a page that does not match its redacted contract.");
  }
  return { events: page.events, nextCursor: page.events.at(-1)?.id ?? after, hasMore: page.hasMore };
}

function transaction<T>(db: DatabaseSync, operation: () => T) {
  db.exec("BEGIN IMMEDIATE");
  try {
    const result = operation();
    db.exec("COMMIT");
    return result;
  } catch (error) {
    db.exec("ROLLBACK");
    throw error;
  }
}

function checkpoint(db: DatabaseSync) {
  return db.prepare("SELECT endpoint, cursor FROM event_checkpoint WHERE singleton = 1").get() as
    { endpoint: string; cursor: string | null } | undefined;
}

function initialize(db: DatabaseSync, endpoint: string) {
  db.exec("PRAGMA busy_timeout = 3000");
  return transaction(db, () => {
    const kind = db.prepare("PRAGMA application_id").get()!.application_id;
    if (kind !== applicationId) {
      if (kind !== 0 || db.prepare("SELECT 1 FROM sqlite_schema LIMIT 1").get()) {
        throw new EventCollectorError("Use a dedicated event collector database for this feed.");
      }
      db.exec(`
        CREATE TABLE event_checkpoint (
          singleton INTEGER PRIMARY KEY CHECK (singleton = 1), endpoint TEXT NOT NULL, cursor TEXT
        ) STRICT;
        CREATE TABLE collected_events (
          sequence INTEGER PRIMARY KEY, id TEXT NOT NULL UNIQUE, at TEXT NOT NULL,
          category TEXT NOT NULL, action TEXT NOT NULL, outcome TEXT NOT NULL
        ) STRICT;
        PRAGMA application_id = ${applicationId};
      `);
      db.prepare("INSERT INTO event_checkpoint VALUES (1, ?, NULL)").run(endpoint);
    }
    const state = checkpoint(db);
    if (!state || state.endpoint !== endpoint) throw new EventCollectorError("This database belongs to a different event feed.");
    return state.cursor;
  });
}

function requireCheckpoint(db: DatabaseSync, prior: string | null) {
  if (checkpoint(db)?.cursor !== prior) {
    throw new EventCollectorError("Another collector advanced the checkpoint. Retry from the saved checkpoint.");
  }
}

function recordPage(db: DatabaseSync, page: Page, prior: string | null) {
  return transaction(db, () => {
    requireCheckpoint(db, prior);
    const insert = db.prepare(`
      INSERT INTO collected_events (id, at, category, action, outcome) VALUES (?, ?, ?, ?, ?)
      ON CONFLICT(id) DO NOTHING
    `);
    const exact = db.prepare("SELECT 1 FROM collected_events WHERE id = ? AND at = ? AND category = ? AND action = ? AND outcome = ?");
    let inserted = 0;
    for (const event of page.events) {
      const fields = eventKeys.map(key => event[key]);
      if (insert.run(...fields).changes) {
        inserted++;
      } else if (!exact.get(...fields)) {
        throw new EventCollectorError("A stored event ID was returned with different content.");
      } else if (event.id === page.nextCursor) {
        throw new EventCollectorError("A replay ended at a previously collected cursor. Reconcile the feed before retrying.");
      }
    }
    db.prepare("UPDATE event_checkpoint SET cursor = ? WHERE singleton = 1").run(page.nextCursor);
    return inserted;
  });
}

const dayMs = 86_400_000;

function reportPeriod(input: string) {
  const now = Date.now();
  const day = input === "yesterday" ? new Date(now - dayMs).toISOString().slice(0, 10) : input;
  const start = Date.parse(day + "T00:00:00.000Z");
  if (!/^\d{4}-\d{2}-\d{2}$/.test(day) || !Number.isFinite(start) ||
      new Date(start).toISOString().slice(0, 10) !== day || start + dayMs > now) {
    throw new EventCollectorError("Use yesterday or a completed UTC day in YYYY-MM-DD format.");
  }
  return { day, since: new Date(start).toISOString(), until: new Date(start + dayMs).toISOString() };
}

function dailyReport(db: DatabaseSync, period: ReturnType<typeof reportPeriod>, cursor: string | null) {
  return transaction(db, () => {
    requireCheckpoint(db, cursor);
    db.exec("CREATE INDEX IF NOT EXISTS collected_events_time ON collected_events(at)");
    const counts = db.prepare(`
      SELECT ${activityCountsSql} FROM collected_events WHERE at >= ? AND at < ?
    `).get(period.since, period.until);
    return { day: period.day, ...counts };
  });
}

export async function collectEvents({ endpoint, token, database, reportDay, pageSize = 50, fetch: fetchPage = fetch }: Options) {
  const period = reportDay === undefined ? undefined : reportPeriod(reportDay);
  const url = eventEndpoint(endpoint);
  if (!isMachineToken(token)) throw new EventCollectorError("The event subscriber token has an invalid format.");
  if (!Number.isInteger(pageSize) || pageSize < 1 || pageSize > 100) {
    throw new EventCollectorError("The event page size must be between 1 and 100.");
  }
  const db = new DatabaseSync(configuredPath(database));
  try {
    let cursor = initialize(db, url.href);
    let inserted = 0;
    let pages = 0;
    let caughtUp = false;
    while (pages < 20 && !caughtUp) {
      const page = await poll(fetchPage, url, token, cursor, pageSize);
      if (page.events.length) inserted += recordPage(db, page, cursor);
      cursor = page.nextCursor;
      pages++;
      caughtUp = !page.hasMore;
    }
    if (period && !caughtUp) {
      throw new EventCollectorError("The feed has more pages. Retry the same report day from the saved checkpoint.");
    }
    return { inserted, pages, caughtUp, ...(period && { report: dailyReport(db, period, cursor) }) };
  } finally {
    db.close();
  }
}
