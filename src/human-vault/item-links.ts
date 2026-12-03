import type { DatabaseSync } from "node:sqlite";
import { Problem } from "../api/problems.ts";
import type { Actor, Envelope } from "./store.ts";

export const itemLinkDurations = [300, 3600, 86400, 604800] as const;
export const maxItemLinkCiphertext = 8192;
type Source = { id: string; item: string; version: number };
type Offer = Source & { recipient: string; duration: number; sealed: Envelope };
type LinkRow = {
  id: string; recipient: string; owner: string; version: number; created_at: number; expires_at: number;
  revoked_at: number | null; opened_at: number | null; opens: number; sealed: string | null;
};
type Audit = (actor: Actor, request: string, action: string, status: number, id: string) => void;

export function initializeItemLinks(db: DatabaseSync) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS item_links (
      id TEXT PRIMARY KEY, vault TEXT NOT NULL REFERENCES vaults(id), item TEXT NOT NULL, version INTEGER NOT NULL,
      recipient TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
      revoked_at INTEGER, opened_at INTEGER, opens INTEGER NOT NULL DEFAULT 0, sealed TEXT
    ) STRICT;
    CREATE INDEX IF NOT EXISTS item_link_history ON item_links(vault, item, created_at DESC, id DESC);
  `);
}

function metadata(row: LinkRow, now: number) {
  return {
    id: row.id, recipient: row.recipient, version: row.version, createdAt: row.created_at, expiresAt: row.expires_at,
    revokedAt: row.revoked_at, lastOpenedAt: row.opened_at, openCount: row.opens,
    status: row.revoked_at !== null ? "revoked" : row.expires_at <= now ? "expired" : "active",
  };
}

export function itemLinks(db: DatabaseSync, clock: () => number,
  atomic: <T>(operation: () => T) => T,
  personalVault: (actor: Actor) => { id: string } | undefined,
  shareAvailable: (actor: Actor) => boolean, audit: Audit) {
  function ownedVault(actor: Actor) {
    const vault = personalVault(actor);
    if (!vault || !shareAvailable(actor)) throw new Problem(403);
    return vault.id;
  }

  function create(actor: Actor, offer: Offer, request: string) {
    return atomic(() => {
      const vault = ownedVault(actor);
      const now = clock();
      // Compare the currently active revision in the same transaction as the new link.
      const current = db.prepare(`
        SELECT r.version, r.envelope IS NOT NULL AS available, l.archived, l.purged
        FROM revisions r LEFT JOIN item_lifecycle l ON r.vault = l.vault AND r.item = l.item
        WHERE r.vault = ? AND r.item = ? ORDER BY r.version DESC LIMIT 1
      `).get(vault, offer.item);
      if (!current?.available || current.archived || current.purged) throw new Problem(403);
      if (current.version !== offer.version) throw new Problem(409);
      const writes = db.prepare(`
        INSERT OR IGNORE INTO item_links (id, vault, item, version, recipient, created_at, expires_at, sealed)
        SELECT ?, ?, ?, ?, ?, ?, ?, ? WHERE (
          SELECT COUNT(*) FROM item_links WHERE vault = ? AND item = ? AND expires_at > ? AND revoked_at IS NULL
        ) < 20
      `).run(offer.id, vault, offer.item, offer.version, offer.recipient, now, now + offer.duration * 1000,
        JSON.stringify(offer.sealed), vault, offer.item, now);
      if (!writes.changes) throw new Problem(409);
      audit(actor, request, "create_item_link", 201, offer.id);
    });
  }

  function history(actor: Actor, item: string) {
    return atomic(() => {
      const vault = ownedVault(actor);
      const now = clock();
      db.prepare("UPDATE item_links SET sealed = NULL WHERE vault = ? AND item = ? AND expires_at <= ? AND sealed IS NOT NULL")
        .run(vault, item, now);
      const rows = db.prepare(`
        SELECT id, recipient, version, created_at, expires_at, revoked_at, opened_at, opens
        FROM item_links WHERE vault = ? AND item = ?
        ORDER BY CASE WHEN revoked_at IS NULL AND expires_at > ? THEN 0 ELSE 1 END, created_at DESC, id DESC LIMIT 50
      `).all(vault, item, now) as LinkRow[];
      return rows.map(row => metadata(row, now));
    });
  }

  function revoke(actor: Actor, item: string, id: string, request: string) {
    return atomic(() => {
      const vault = ownedVault(actor);
      const now = clock();
      const result = db.prepare(`
        UPDATE item_links SET revoked_at = CASE WHEN expires_at > ? THEN COALESCE(revoked_at, ?) ELSE revoked_at END,
          sealed = NULL WHERE id = ? AND vault = ? AND item = ?
      `).run(now, now, id, vault, item);
      if (!result.changes) throw new Problem(403);
      audit(actor, request, "revoke_item_link", 200, id);
    });
  }

  // Archive and trash call this inside the source item's write transaction.
  function retireItem(vault: string, item: string, now: number) {
    db.prepare(`
      UPDATE item_links SET revoked_at = CASE WHEN expires_at > ? THEN ? ELSE revoked_at END, sealed = NULL
      WHERE vault = ? AND item = ? AND sealed IS NOT NULL AND revoked_at IS NULL
    `).run(now, now, vault, item);
  }

  function admit(actor: Actor, id: string, request?: string) {
    return atomic(() => {
      const now = clock();
      const row = db.prepare(`
        SELECT l.expires_at, l.sealed, v.subject AS owner
        FROM item_links l JOIN vaults v ON l.vault = v.id
        WHERE l.id = ? AND v.issuer = ? AND v.tenant = ? AND l.recipient = ?
          AND l.revoked_at IS NULL AND l.expires_at > ? AND l.sealed IS NOT NULL
      `).get(id, actor.issuer, actor.tenant, actor.subject, now) as
        { expires_at: number; sealed: string; owner: string } | undefined;
      if (!row || !shareAvailable(actor) || !shareAvailable({ ...actor, subject: row.owner })) throw new Problem(403);
      const remainingMs = row.expires_at - now;
      if (!request) return { remainingMs };
      db.prepare("UPDATE item_links SET opened_at = ?, opens = opens + 1 WHERE id = ?").run(now, id);
      audit(actor, request, "open_item_link", 200, id);
      return { remainingMs, sealed: JSON.parse(row.sealed) as Envelope };
    });
  }

  return { create, history, revoke, retireItem, admit };
}
