import { createHash, randomUUID } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { Problem } from "../api/problems.ts";
import type { Actor, Envelope } from "./store.ts";
import { parseWalletReference } from "./web/wallet-reference.mjs";

type WalletReference = NonNullable<ReturnType<typeof parseWalletReference>>;
type Operation = "link" | "use";
type Outcome = "approved" | "handed-off" | "cancelled" | "denied" | "unavailable";
export type WalletPreview = (input: { operation: Operation; actor: Actor; reference: WalletReference },
  signal: AbortSignal) => Promise<Outcome>;
export const walletPasskeyTables = ["vault_wallet_passkeys"] as const;

export function walletReference(value: unknown) {
  const ref = parseWalletReference(value);
  if (!ref) throw new Problem(400);
  return ref;
}

export function referenceBinding(reference: WalletReference) {
  return createHash("sha256").update(JSON.stringify([
    reference.provider, reference.version, reference.credentialRef, reference.origin,
  ])).digest("base64url");
}

export async function walletPreview(provider: WalletPreview | undefined, operation: Operation, actor: Actor,
  reference: WalletReference) {
  if (!provider) return "unavailable";
  const signal = AbortSignal.timeout(2500);
  const deadline = new Promise<"unavailable">(resolve => {
    signal.addEventListener("abort", () => resolve("unavailable"), { once: true });
  });
  try {
    const result = await Promise.race([provider({ operation, actor: { ...actor }, reference: { ...reference } }, signal), deadline]);
    if (result === "denied" || result === "cancelled") return result;
    if (operation === "link" && result === "approved") return result;
    return operation === "use" && result === "handed-off" ? result : "unavailable";
  } catch {
    return "unavailable";
  }
}

export function initializeWalletPasskeys(db: DatabaseSync) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS vault_wallet_passkeys (
      vault TEXT NOT NULL REFERENCES vaults(id), item TEXT NOT NULL, revision TEXT NOT NULL,
      sealed TEXT, binding TEXT, PRIMARY KEY (vault, item),
      CHECK ((sealed IS NULL) = (binding IS NULL))
    ) STRICT;
  `);
}

type WalletLink = { sealed: Envelope; binding: string };

export function walletPasskeys(db: DatabaseSync, requireVault: (actor: Actor, vault: string) => void,
  atomic: <T>(operation: () => T) => T) {
  const latest = db.prepare(`
    SELECT r.version, r.envelope, l.archived
    FROM revisions r LEFT JOIN item_lifecycle l ON l.vault = r.vault AND l.item = r.item
    WHERE r.vault = ? AND r.item = ? ORDER BY r.version DESC LIMIT 1
  `);
  const load = db.prepare("SELECT sealed, binding, revision FROM vault_wallet_passkeys WHERE vault = ? AND item = ?");
  const save = db.prepare(`
    INSERT INTO vault_wallet_passkeys (vault, item, revision, sealed, binding) VALUES (?, ?, ?, ?, ?)
    ON CONFLICT(vault, item) DO UPDATE SET revision=excluded.revision, sealed=excluded.sealed, binding=excluded.binding
  `);
  const remove = db.prepare("DELETE FROM vault_wallet_passkeys WHERE vault = ? AND item = ?");

  function get(actor: Actor, vault: string, item: string) {
    requireVault(actor, vault);
    const latestItem = latest.get(vault, item);
    if (!latestItem?.envelope || latestItem.archived === 1) throw new Problem(403);
    const row = load.get(vault, item);
    return { itemVersion: Number(latestItem.version), revision: typeof row?.revision === "string" ? row.revision : null,
      sealed: typeof row?.sealed === "string" ? JSON.parse(row.sealed) as Envelope : null,
      binding: typeof row?.binding === "string" ? row.binding : null };
  }

  function match(actor: Actor, vault: string, item: string, itemVersion: number, revision: string | null) {
    const state = get(actor, vault, item);
    if (state.itemVersion !== itemVersion || state.revision !== revision) throw new Problem(409);
    return state;
  }

  function set(actor: Actor, vault: string, item: string, itemVersion: number, revision: string | null, link: WalletLink | null,
    record?: () => void) {
    atomic(() => {
      match(actor, vault, item, itemVersion, revision);
      save.run(vault, item, randomUUID(), link ? JSON.stringify(link.sealed) : null, link?.binding ?? null);
      record?.();
    });
  }

  return { get, match, set, retire: (vault: string, item: string) => remove.run(vault, item) };
}
