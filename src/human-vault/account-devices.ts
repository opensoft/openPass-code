import { createHash, randomBytes, verify } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { Problem } from "../api/problems.ts";
import { UUID_PATTERN } from "../api/http.ts";
import type { Authority, Context } from "./trusted-devices.ts";

export const accountFields = {
  account_list: [], account_register: ["id", "label", "signing"], account_verify: ["id"],
  account_confirm: ["ticket", "proof"], account_check: ["id"],
  account_retire: ["id", "target"], account_remove: ["ticket", "proof"],
} as const;

type Registration = { id: string; label: string; signing: string; instance: string };
type Receipt = { scope: string; id: string; instance: string; travel: number };
type Challenge = Receipt & {
  session: Authority; expires: number; nonce: string; registration: Registration;
  purpose: "account_verify" | "account_register" | "account_retire"; target?: Registration;
};
const receipts = new WeakMap<Authority, Receipt>();
const token = () => randomBytes(32).toString("base64url");
const digest = (data: unknown[]) => createHash("sha256").update(JSON.stringify(data)).digest("base64url");
const deny = (): never => { throw new Problem(403); };

export function boundAccount(session: Authority) {
  return receipts.get(session)?.instance;
}

export function clearAccount(session: Authority) {
  receipts.delete(session);
}

function scopeOf(ctx: Context) {
  const { actor, binding, epoch } = ctx.session;
  return digest(["openpass-account-v1", ctx.origin, actor.issuer, actor.tenant, actor.subject, binding, epoch]);
}

// No vault lookup, key agreement, enrollment envelope or unlock authority on this route.
export function accountDevices(db: DatabaseSync, clock: () => number,
  point: (value: unknown) => import("node:crypto").KeyObject) {
  db.exec(`CREATE TABLE IF NOT EXISTS account_devices (
    id TEXT PRIMARY KEY, scope TEXT NOT NULL, instance TEXT NOT NULL UNIQUE,
    label TEXT NOT NULL, signing TEXT NOT NULL UNIQUE, enrolled INTEGER NOT NULL
  ) STRICT;
  CREATE INDEX IF NOT EXISTS account_device_owner ON account_devices(scope);`);
  const challenges = new Map<string, Challenge>();
  function read(scope: string, id: unknown): Registration {
    if (typeof id !== "string" || !UUID_PATTERN.test(id)) throw new Problem(400);
    const row = db.prepare("SELECT id, label, signing, instance FROM account_devices WHERE scope=? AND id=?")
      .get(scope, id);
    if (!row) return deny();
    return row as Registration;
  }
  function requireAccount(ctx: Context, expected?: string) {
    const prior = receipts.get(ctx.session);
    if (!prior || prior.scope !== scopeOf(ctx) || prior.travel !== ctx.travel ||
        (expected !== undefined && prior.instance !== expected) ||
        read(prior.scope, prior.id).instance !== prior.instance) return deny();
    return prior;
  }
  function link(ctx: Context, signing: string, agreement: string, label: string) {
    const receipt = requireAccount(ctx);
    const registration = read(receipt.scope, receipt.id);
    if (label !== registration.label || signing === registration.signing || agreement === registration.signing) return deny();
    return receipt.instance;
  }
  function execute(ctx: Context, action: keyof typeof accountFields, body: Record<string, unknown>) {
    const { session, travel } = ctx;
    const scope = scopeOf(ctx);
    const now = clock();
    for (const [ticket, item] of challenges) if (item.expires <= now) challenges.delete(ticket);
    if (action === "account_list") {
      return { scope, devices: db.prepare("SELECT id,label,enrolled FROM account_devices WHERE scope=? ORDER BY enrolled")
        .all(scope) };
    }
    if (action === "account_check") {
      if (requireAccount(ctx).id !== body.id) return deny();
      return { scope };
    }
    if (action === "account_confirm" || action === "account_remove") {
      const ticket = body.ticket;
      if (typeof ticket !== "string") throw new Problem(400);
      const item = challenges.get(ticket);
      if (!item || item.session !== session || item.scope !== scope || item.travel !== travel) return deny();
      challenges.delete(ticket);
      ctx.auditDevice(item.id);
      if ((action === "account_remove") !== (item.purpose === "account_retire") ||
          (boundAccount(session) && boundAccount(session) !== item.instance) ||
          typeof body.proof !== "string" || !/^[A-Za-z0-9_-]{10,96}$/.test(body.proof) ||
          !verify("sha256", Buffer.from("openpass-account-device-v1:" + item.nonce),
            point(item.registration.signing), Buffer.from(body.proof, "base64url"))) return deny();
      if (item.purpose === "account_register") {
        if (db.prepare("SELECT 1 FROM account_devices WHERE scope=? LIMIT 1 OFFSET 15").get(scope)) throw new Problem(409);
        const { id, label, signing, instance } = item.registration;
        if (!db.prepare("INSERT OR IGNORE INTO account_devices VALUES (?,?,?,?,?,?)")
          .run(id, scope, instance, label, signing, now).changes) throw new Problem(409);
      } else if (read(scope, item.id).instance !== item.instance) return deny();
      if (item.target) {
        requireAccount(ctx, item.instance);
        const { id, instance } = item.target;
        if (read(scope, id).instance !== instance) return deny();
        ctx.auditDevice(id);
        // The instance changes even if the same local key is later registered again.
        db.prepare("DELETE FROM vault_trusted_devices WHERE json_extract(record,'$.account')=?").run(instance);
        db.prepare("DELETE FROM account_devices WHERE scope=? AND instance=?").run(scope, instance);
        for (const [key, entry] of challenges) {
          if (entry.id === id || entry.target?.instance === instance) challenges.delete(key);
        }
        ctx.endRegistrationSessions(instance);
        return { removed: id };
      }
      receipts.set(session, { scope, id: item.id, instance: item.instance, travel });
      return { scope, id: item.id };
    }
    if (challenges.size >= 256) throw new Problem(503);
    let registration: Registration;
    let target: Registration | undefined;
    if (action === "account_register") {
      const { id, label, signing } = body;
      if (typeof id !== "string" || !UUID_PATTERN.test(id) || typeof label !== "string" ||
          !/^[\p{L}\p{N} ._-]{1,48}$/u.test(label) || label.trim() !== label ||
          typeof signing !== "string") throw new Problem(400);
      point(signing);
      if (boundAccount(session) || db.prepare("SELECT 1 FROM account_devices WHERE id=? OR signing=?").get(id, signing)) {
        return deny();
      }
      registration = { id, label, signing, instance: token() };
    } else {
      registration = read(scope, body.id);
      if (action === "account_retire") {
        requireAccount(ctx, registration.instance);
        target = read(scope, body.target);
      }
    }
    const { id, instance } = registration;
    if (boundAccount(session) && boundAccount(session) !== instance) return deny();
    const ticket = token();
    const expires = now + 90_000;
    const nonce = digest(["openpass-account-action-v1", action, scope, travel, ticket, expires,
      id, instance, registration.label, registration.signing, target?.instance]);
    challenges.set(ticket, { session, scope, travel, id, instance, expires, nonce, registration, purpose: action, target });
    return { scope, id, ticket, nonce };
  }
  return { execute, requireAccount, link };
}
