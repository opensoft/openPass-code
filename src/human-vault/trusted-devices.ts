import { createECDH, createHash, createHmac, createPublicKey, randomBytes, timingSafeEqual, verify } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { Problem } from "../api/problems.ts";
import { UUID_PATTERN } from "../api/http.ts";
import { verifyVaultSignature } from "./rotation.ts";
import type { Actor, VaultKey } from "./store.ts";

type Authority = { actor: Actor; binding: string; epoch: string | null; device?: string };
type Device = { id: string; label: string; signing: string; agreement: string };
type Pair = Device & { scope: string; ticket: string; expires: number };
type Envelope = { ephemeral: string; iv: string; data: string };
type Enrollment = { pair: Pair; wrap: Envelope; signature: string };
type Pending = {
  session: Authority; travel: number; pair: Pair; phase: "enroll" | "waiting" | "unlock" | "verify" | "remove";
  nonce: string; expires: number; confirmation?: Buffer;
};
type Context = {
  origin: string; session: Authority; request: string;
  current: (session: Authority) => boolean; travel: number;
  auditDevice: (id: string) => void;
  revoke: (id: string) => void;
};
const token = () => randomBytes(32).toString("base64url");
const digest = (data: unknown[]) => createHash("sha256").update(JSON.stringify(data)).digest("base64url");
const refuse = (): never => { throw new Problem(403); };

// Keep proof receipts private and tied to the live session object. Only
// session.device may satisfy the post-unlock check or authorize key use.
const verified = new WeakMap<Authority, { id: string; enrollment: string; travel: number }>();

// For session isolation and revocation only.
export function boundDevice(session: Authority) {
  return session.device ?? verified.get(session)?.id;
}

export function clearDeviceBinding(session: Authority) {
  delete session.device;
  verified.delete(session);
}

function requireSameDevice(session: Authority, id: string) {
  const bound = boundDevice(session);
  if (bound && bound !== id) refuse();
}

function binary(value: unknown, length: number) {
  if (typeof value !== "string") throw new Problem(400);
  const raw = Buffer.from(value, "base64url");
  if (raw.length !== length || raw.toString("base64url") !== value) throw new Problem(400);
  return value;
}

function deviceId(value: unknown) {
  if (typeof value !== "string" || !UUID_PATTERN.test(value)) throw new Problem(400);
  return value;
}

function point(value: unknown) {
  const raw = Buffer.from(binary(value, 65), "base64url");
  if (raw[0] !== 4) throw new Problem(400);
  try {
    return createPublicKey({ format: "jwk", key: { kty: "EC", crv: "P-256",
      x: raw.subarray(1, 33).toString("base64url"), y: raw.subarray(33).toString("base64url") } });
  } catch {
    throw new Problem(400);
  }
}

function checkSignature(challenge: Pending, proof: unknown) {
  // A signature collected by the verification-only prompt cannot authorize
  // an unlock, even if the caller substitutes an unlock nonce.
  const message = challenge.phase === "verify" ? "openpass-verify-only-v1:" + challenge.nonce : challenge.nonce;
  if (typeof proof !== "string" || !/^[A-Za-z0-9_-]{10,96}$/.test(proof) ||
      !verify("sha256", Buffer.from(message), point(challenge.pair.signing), Buffer.from(proof, "base64url"))) refuse();
}

function binding(p: Pair) {
  return [p.scope, p.id, p.label, p.signing, p.agreement, p.ticket, p.expires];
}

export const deviceFields = {
  list: [], enroll: ["id", "label", "signing", "agreement"], prove: ["ticket", "proof", "confirmation"],
  inspect: ["code"], approve: ["ticket", "ephemeral", "iv", "data", "signature"],
  cancel: ["ticket"], unlock: ["id"], finish: ["ticket", "proof"],
  verify: ["id"], confirm: ["ticket", "proof"], observe: ["id"],
  retire: ["id"], remove: ["ticket", "signature"], check: ["id"],
} as const;

export function trustedDevices(db: DatabaseSync, clock: () => number, atomic: <T>(fn: () => T) => T,
  vaultFor: (actor: Actor) => { id: string; key: VaultKey } | null,
  audit: (actor: Actor, request: string, action: string, status: number, device: string | null) => void) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS vault_trusted_devices (
      id TEXT PRIMARY KEY, vault TEXT NOT NULL REFERENCES vaults(id), scope TEXT NOT NULL,
      enrolled INTEGER NOT NULL, used INTEGER, record TEXT NOT NULL
    ) STRICT;
    CREATE INDEX IF NOT EXISTS trusted_device_owner ON vault_trusted_devices(vault);
    CREATE TRIGGER IF NOT EXISTS retire_trust_on_key_change AFTER UPDATE OF key ON vaults
    BEGIN DELETE FROM vault_trusted_devices WHERE vault = OLD.id; END;
  `);
  // Like the sessions, unfinished requests never survive service restart.
  const pending = new Map<string, Pending>();
  function execute(ctx: Context, action: keyof typeof deviceFields, body: Record<string, unknown>) {
    const { session, current } = ctx;
    const { actor } = session;
    const vault = vaultFor(actor);
    if (!vault?.key.rotation || !current(session)) return refuse();
    const rotation = vault.key.rotation;
    const scope = digest(["openpass-trust-v1", ctx.origin, actor.issuer, actor.tenant, actor.subject,
      session.binding, session.epoch, vault.id, rotation.generation, rotation.x, rotation.y]);
    const now = clock();
    for (const [ticket, p] of pending) if (p.expires <= now) pending.delete(ticket);
    const device = (id: string) => {
      const row = db.prepare("SELECT record FROM vault_trusted_devices WHERE id = ? AND vault = ? AND scope = ?")
        .get(id, vault.id, scope);
      if (!row) return refuse();
      return JSON.parse(String(row.record)) as Enrollment;
    };
    function issue(phase: Pending["phase"], pair: Pair) {
      if (pending.size >= 256) throw new Problem(503);
      const ticket = phase === "enroll" ? pair.ticket : token();
      const expires = now + 90_000;
      const nonce = digest(["openpass-device-operation-v1", phase, ticket, expires, ...binding(pair)]);
      const item: Pending = { phase, pair, nonce, expires, session, travel: ctx.travel };
      pending.set(ticket, item);
      return { item, ticket, nonce };
    }
    function take(phase: Pending["phase"], same = true) {
      const ticket = binary(body.ticket, 32);
      const item = pending.get(ticket);
      if (!item || item.phase !== phase || item.pair.scope !== scope || (same && item.session !== session)) return refuse();
      // Attach a denial to the validated request, never to a ticket from another scope.
      ctx.auditDevice(item.pair.id);
      pending.delete(ticket);
      if (!current(item.session) || item.travel !== ctx.travel) return refuse();
      return item;
    }
    function finish(id: string | null, result: object = {}) {
      audit(actor, ctx.request, "trusted_device_" + action, 200, id);
      return result;
    }
    if (action === "list") {
      const rows = db.prepare("SELECT id, enrolled, used, record, scope FROM vault_trusted_devices WHERE vault = ?")
        .all(vault.id);
      return { scope, devices: rows.map(row => {
        const { pair } = JSON.parse(String(row.record)) as Enrollment;
        return { id: row.id, label: pair.label, enrolled: row.enrolled, used: row.used, eligible: row.scope === scope };
      }) };
    }
    if (action === "enroll") {
      const id = deviceId(body.id);
      const { label } = body;
      if (typeof label !== "string" || !/^[\p{L}\p{N} ._-]{1,48}$/u.test(label) || label.trim() !== label) throw new Problem(400);
      const signing = binary(body.signing, 65);
      const agreement = binary(body.agreement, 65);
      point(signing);
      point(agreement);
      if (signing === agreement || db.prepare("SELECT 1 FROM vault_trusted_devices WHERE id = ?").get(id)) return refuse();
      const pair = { id, scope, label, signing, agreement, ticket: token(), expires: now + 180_000 };
      const { item, nonce } = issue("enroll", pair);
      const ephemeral = createECDH("prime256v1");
      const peer = ephemeral.generateKeys().toString("base64url");
      const shared = ephemeral.computeSecret(Buffer.from(agreement, "base64url"));
      item.confirmation = createHmac("sha256", shared).update(nonce).digest();
      shared.fill(0);
      return finish(id, { pair, nonce, peer });
    }
    if (action === "prove") {
      const p = take("enroll");
      checkSignature(p, body.proof);
      if (!p.confirmation || !timingSafeEqual(p.confirmation, Buffer.from(binary(body.confirmation, 32), "base64url"))) return refuse();
      pending.set(p.pair.ticket, { ...p, phase: "waiting", expires: p.pair.expires, confirmation: undefined });
      return finish(p.pair.id, { pair: p.pair });
    }
    if (action === "cancel") return finish(take("waiting").pair.id);
    if (action === "inspect") {
      const matches = [...pending.values()].filter(p => p.phase === "waiting" && p.pair.scope === scope && p.travel === ctx.travel &&
        digest(binding(p.pair)).slice(0, 12) === body.code);
      if (matches.length !== 1 || !current(matches[0]!.session)) return refuse();
      return finish(matches[0]!.pair.id, { pair: matches[0]!.pair });
    }
    if (action === "approve") {
      const { pair, session: target } = take("waiting", false);
      requireSameDevice(target, pair.id);
      const wrap = { ephemeral: binary(body.ephemeral, 65), iv: binary(body.iv, 12), data: binary(body.data, 48) };
      point(wrap.ephemeral);
      const signature = binary(body.signature, 64);
      if (!verifyVaultSignature(["openpass-approve-v1", ...binding(pair), wrap.ephemeral, wrap.iv, wrap.data], rotation, signature)) return refuse();
      if (db.prepare("SELECT 1 FROM vault_trusted_devices WHERE vault = ? LIMIT 1 OFFSET 15").get(vault.id)) throw new Problem(409);
      const result = db.prepare("INSERT OR IGNORE INTO vault_trusted_devices VALUES (?, ?, ?, ?, NULL, ?)")
        .run(pair.id, vault.id, scope, now, JSON.stringify({ pair, wrap, signature }));
      if (!result.changes) throw new Problem(409);
      target.device = pair.id;
      return finish(pair.id);
    }
    if (action === "verify") {
      const { pair } = device(deviceId(body.id));
      const { ticket, nonce } = issue("verify", pair);
      return finish(pair.id, { ticket, nonce });
    }
    if (action === "confirm") {
      const p = take("verify");
      const { pair } = device(p.pair.id);
      if (pair.ticket !== p.pair.ticket) return refuse();
      requireSameDevice(session, pair.id);
      checkSignature(p, body.proof);
      const receipt = finish(pair.id, { scope });
      verified.set(session, { id: pair.id, enrollment: pair.ticket, travel: ctx.travel });
      return receipt;
    }
    if (action === "observe") {
      const id = deviceId(body.id);
      const prior = verified.get(session);
      if (prior?.id !== id || prior.travel !== ctx.travel || device(id).pair.ticket !== prior.enrollment) return refuse();
      return { scope };
    }
    if (action === "unlock") {
      const { pair, wrap } = device(deviceId(body.id));
      const { ticket, nonce } = issue("unlock", pair);
      return finish(pair.id, { ticket, nonce, peer: wrap.ephemeral });
    }
    if (action === "finish") {
      const p = take("unlock");
      const entry = device(p.pair.id);
      if (entry.pair.ticket !== p.pair.ticket) return refuse();
      requireSameDevice(session, p.pair.id);
      checkSignature(p, body.proof);
      db.prepare("UPDATE vault_trusted_devices SET used = ? WHERE id = ?").run(now, p.pair.id);
      session.device = p.pair.id;
      return finish(p.pair.id, entry);
    }
    if (action === "check") {
      const id = deviceId(body.id);
      if (session.device !== id) return refuse();
      device(id);
      return { scope };
    }
    // Owners can remove a device enrolled through a different authorized provider.
    if (action === "retire") {
      const id = deviceId(body.id);
      const row = db.prepare("SELECT record FROM vault_trusted_devices WHERE id = ? AND vault = ?").get(id, vault.id);
      if (!row) return refuse();
      const { pair } = JSON.parse(String(row.record)) as Enrollment;
      const { ticket, nonce } = issue("remove", { ...pair, scope });
      return finish(id, { ticket, nonce });
    }
    const { pair, nonce } = take("remove");
    if (!verifyVaultSignature(["openpass-remove-v1", nonce], rotation, binary(body.signature, 64))) return refuse();
    if (!db.prepare("DELETE FROM vault_trusted_devices WHERE vault = ? AND id = ? AND json_extract(record,'$.pair.ticket') = ?")
      .run(vault.id, pair.id, pair.ticket).changes) return refuse();
    for (const [ticket, p] of pending) if (p.pair.id === pair.id) pending.delete(ticket);
    ctx.revoke(pair.id);
    return finish(pair.id);
  }
  return (ctx: Context, action: keyof typeof deviceFields, body: Record<string, unknown>) =>
    atomic(() => execute(ctx, action, body));
}
