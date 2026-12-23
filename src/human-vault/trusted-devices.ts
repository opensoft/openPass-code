import { accountDevices, accountFields, clearAccount } from "./account-devices.ts";
import { createECDH, createHash, createHmac, createPublicKey, randomBytes, timingSafeEqual, verify } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { Problem } from "../api/problems.ts";
import { UUID_PATTERN } from "../api/http.ts";
import { verifyVaultSignature } from "./rotation.ts";
import type { RecoveryKit } from "./recovery.ts";
import type { Actor, VaultKey } from "./store.ts";

export type Authority = { actor: Actor; binding: string; epoch: string | null; device?: string };
type Device = { id: string; label: string; signing: string; agreement: string };
type Pair = Device & { scope: string; ticket: string; expires: number };
type Envelope = { ephemeral: string; iv: string; data: string };
type Enrollment = { account?: string; pair: Pair; wrap: Envelope; signature: string };
type Pending = {
  session: Authority; travel: number; pair: Pair; phase: "enroll" | "waiting" | "unlock" | "verify" | "remove" | "kit" | "renew";
  renewal?: Pair;
  nonce: string; expires: number; confirmation?: Buffer; account?: string;
};
export type Context = {
  origin: string; session: Authority; request: string;
  current: (session: Authority) => boolean; travel: number;
  auditDevice: (id: string) => void;
  revoke: (id: string) => void;
  endRegistrationSessions: (instance: string) => void;
};
const token = () => randomBytes(32).toString("base64url");
const digest = (data: unknown[]) => createHash("sha256").update(JSON.stringify(data)).digest("base64url");
const refuse = (): never => { throw new Problem(403); };

// The previous service matches a bare v1 scope. Give linked grants a distinct
// storage namespace without changing the signed pair or the phone's key lookup.
const linkedPrefix = "account-v1:";
function storageScope(scope: string, account?: string) {
  return account === undefined ? scope : linkedPrefix + scope;
}

// Keep proof receipts private and tied to the live session object. Only
// session.device may satisfy the post-unlock check or authorize key use.
const verified = new WeakMap<Authority, { id: string; enrollment: string; travel: number }>();

// For session isolation and revocation only.
export function boundDevice(session: Authority) {
  return session.device ?? verified.get(session)?.id;
}

export function clearDeviceBinding(session: Authority) {
  clearAccount(session);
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
  ...accountFields, authorize: ["id", "label", "signing", "agreement"],
  list: [], enroll: ["id", "label", "signing", "agreement"], prove: ["ticket", "proof", "confirmation"],
  inspect: ["code"], approve: ["ticket", "ephemeral", "iv", "data", "signature"],
  kit_begin: ["id"], kit_open: ["ticket", "proof", "id", "signing", "agreement"],
  kit_activate: ["ticket", "proof", "ephemeral", "iv", "data", "signature", "kit", "kitSignature"],
  cancel: ["ticket"], unlock: ["id"], finish: ["ticket", "proof"],
  verify: ["id"], confirm: ["ticket", "proof"], observe: ["id"],
  retire: ["id"], remove: ["ticket", "signature"], check: ["id"],
} as const;

export function trustedDevices(db: DatabaseSync, clock: () => number, atomic: <T>(fn: () => T) => T,
  vaultFor: (actor: Actor) => { id: string; key: VaultKey } | null,
  audit: (actor: Actor, request: string, action: string, status: number, device: string | null) => void,
  applyKit: (actor: Actor, vault: string, expected: number, kit: RecoveryKit, signature: string,
    request: string, renewal: string) => VaultKey) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS vault_trusted_devices (
      id TEXT PRIMARY KEY, vault TEXT NOT NULL REFERENCES vaults(id), scope TEXT NOT NULL,
      enrolled INTEGER NOT NULL, used INTEGER, record TEXT NOT NULL
    ) STRICT;
    CREATE INDEX IF NOT EXISTS trusted_device_owner ON vault_trusted_devices(vault);
    CREATE TRIGGER IF NOT EXISTS retire_trust_on_key_change AFTER UPDATE OF key ON vaults
    BEGIN DELETE FROM vault_trusted_devices WHERE vault = OLD.id; END;
  `);
  // Upgrade only the early account preview's untagged rows. Reopening a
  // database leaves both legacy grants and already tagged records alone.
  db.prepare(`UPDATE vault_trusted_devices SET scope = ? || scope
    WHERE CASE WHEN json_valid(record) THEN
      json_type(record, '$.account') = 'text' AND scope = json_extract(record, '$.pair.scope')
    END`).run(linkedPrefix);
  // Like the sessions, unfinished requests never survive service restart.
  const pending = new Map<string, Pending>();
  const accounts = accountDevices(db, clock, point);
  function execute(ctx: Context, action: keyof typeof deviceFields, body: Record<string, unknown>) {
    const { session, current } = ctx;
    const { actor } = session;
    if (!current(session)) return refuse();
    if (Object.hasOwn(accountFields, action)) {
      let id: string | null = typeof body.id === "string" ? body.id : null;
      const result = accounts.execute({ ...ctx, auditDevice(value) { id = value; ctx.auditDevice(value); } },
        action as keyof typeof accountFields, body);
      if (action !== "account_list" && action !== "account_check") {
        audit(actor, ctx.request, "trusted_device_" + action, 200, id);
      }
      return result;
    }
    const vault = vaultFor(actor);
    if (!vault?.key.rotation) return refuse();
    const rotation = vault.key.rotation;
    const scopeFor = (generation: number) => digest(["openpass-trust-v1", ctx.origin, actor.issuer, actor.tenant,
      actor.subject, session.binding, session.epoch, vault.id, generation, rotation.x, rotation.y]);
    const scope = scopeFor(rotation.generation);
    const now = clock();
    for (const [ticket, p] of pending) if (p.expires <= now) pending.delete(ticket);
    const matchesScope = (stored: unknown, entry: Enrollment) =>
      entry.pair.scope === scope && stored === storageScope(scope, entry.account);
    const device = (id: string) => {
      const row = db.prepare("SELECT scope, record FROM vault_trusted_devices WHERE id = ? AND vault = ?")
        .get(id, vault.id);
      if (!row) return refuse();
      const entry = JSON.parse(String(row.record)) as Enrollment;
      if (!matchesScope(row.scope, entry)) return refuse();
      if (entry.account !== undefined) accounts.requireAccount(ctx, entry.account);
      return entry;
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
      if (item.account) accounts.requireAccount({ ...ctx, session: item.session }, item.account);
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
        const entry = JSON.parse(String(row.record)) as Enrollment;
        const { pair, account } = entry;
        let eligible = matchesScope(row.scope, entry);
        if (account !== undefined && eligible) {
          try { accounts.requireAccount(ctx, account); } catch (error) {
            if (!(error instanceof Problem)) throw error;
            eligible = false;
          }
        }
        return { id: row.id, label: pair.label, enrolled: row.enrolled, used: row.used, eligible,
          ...(account && { linked: true }) };
      }) };
    }
    if (action === "enroll" || action === "authorize") {
      const id = deviceId(body.id);
      const { label } = body;
      if (typeof label !== "string" || !/^[\p{L}\p{N} ._-]{1,48}$/u.test(label) || label.trim() !== label) throw new Problem(400);
      const signing = binary(body.signing, 65);
      const agreement = binary(body.agreement, 65);
      point(signing);
      point(agreement);
      if (signing === agreement || db.prepare("SELECT 1 FROM vault_trusted_devices WHERE id = ?").get(id)) return refuse();
      const pair = { id, scope, label, signing, agreement, ticket: token(), expires: now + 180_000 };
      const account = action === "authorize" ? accounts.link(ctx, signing, agreement, label) : undefined;
      const { item, nonce } = issue("enroll", pair);
      if (account) item.account = account;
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
    function approvedEnvelope(pair: Pair) {
      const wrap = { ephemeral: binary(body.ephemeral, 65), iv: binary(body.iv, 12), data: binary(body.data, 48) };
      point(wrap.ephemeral);
      const signature = binary(body.signature, 64);
      if (!verifyVaultSignature(["openpass-approve-v1", ...binding(pair), wrap.ephemeral, wrap.iv, wrap.data], rotation, signature)) return refuse();
      return { wrap, signature };
    }
    if (action === "approve") {
      const { pair, session: target, account } = take("waiting", false);
      requireSameDevice(target, pair.id);
      const { wrap, signature } = approvedEnvelope(pair);
      if (db.prepare("SELECT 1 FROM vault_trusted_devices WHERE vault = ? LIMIT 1 OFFSET 15").get(vault.id)) throw new Problem(409);
      const result = db.prepare("INSERT OR IGNORE INTO vault_trusted_devices VALUES (?, ?, ?, ?, NULL, ?)")
        .run(pair.id, vault.id, storageScope(scope, account), now, JSON.stringify({ pair, wrap, signature, account }));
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
    // Re-read the original grant and registration for every step, including
    // the final write. Neither account verification nor a prior unlock suffices.
    function kitGrant(id: string, original?: Pair) {
      const current = device(id);
      requireSameDevice(session, id);
      if (!current.account || (original && current.pair.ticket !== original.ticket)) return refuse();
      return { ...current, account: current.account };
    }
    if (action === "kit_begin") {
      const { pair, wrap } = kitGrant(deviceId(body.id));
      const { ticket, nonce } = issue("kit", pair);
      return finish(pair.id, { ticket, nonce, peer: wrap.ephemeral, nextScope: scopeFor(rotation.generation + 1) });
    }
    if (action === "kit_open") {
      const p = take("kit");
      const entry = kitGrant(p.pair.id, p.pair);
      checkSignature(p, body.proof);
      const id = deviceId(body.id);
      const signing = binary(body.signing, 65);
      const agreement = binary(body.agreement, 65);
      point(signing);
      point(agreement);
      if (signing === agreement || db.prepare("SELECT 1 FROM vault_trusted_devices WHERE id = ?").get(id) ||
          accounts.link(ctx, signing, agreement, entry.pair.label) !== entry.account) return refuse();
      const { ticket, item } = issue("renew", p.pair);
      item.expires = now + 600_000;
      item.account = entry.account;
      item.renewal = { id, signing, agreement, scope: scopeFor(rotation.generation + 1),
        label: entry.pair.label, ticket, expires: item.expires };
      item.nonce = digest(["openpass-kit-renew-v1", ...binding(p.pair), ...binding(item.renewal)]);
      return finish(p.pair.id, { pair: entry.pair, wrap: entry.wrap, signature: entry.signature,
        renewal: item.renewal, nonce: item.nonce });
    }
    if (action === "kit_activate") {
      const p = take("renew");
      const { account } = kitGrant(p.pair.id, p.pair);
      const pair = p.renewal;
      if (!pair || p.account !== account || pair.scope !== scopeFor(rotation.generation + 1) || !body.kit) return refuse();
      checkSignature({ ...p, pair }, body.proof);
      const { wrap, signature } = approvedEnvelope(pair);
      // The normal key-update trigger retires every old permission. Reinsert
      // only the phone whose new envelope was opened before activation.
      applyKit(actor, vault.id, rotation.generation, body.kit as RecoveryKit, binary(body.kitSignature, 64),
        ctx.request, pair.ticket);
      const inserted = db.prepare("INSERT INTO vault_trusted_devices VALUES (?, ?, ?, ?, NULL, ?)")
        .run(pair.id, vault.id, storageScope(pair.scope, account), now, JSON.stringify({ pair, wrap, signature, account }));
      if (!inserted.changes) throw new Problem(409);
      audit(actor, ctx.request + ".renew", "trusted_device_kit_activate", 200, pair.id);
      return {};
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
      return finish(p.pair.id, { pair: entry.pair, wrap: entry.wrap, signature: entry.signature });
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
    const removed = db.prepare(`DELETE FROM vault_trusted_devices
      WHERE vault = ? AND id = ? AND json_extract(record,'$.pair.ticket') = ?
      RETURNING json_extract(record,'$.account') AS registration`).get(vault.id, pair.id, pair.ticket);
    if (!removed) return refuse();
    for (const [ticket, p] of pending) if (p.pair.id === pair.id) pending.delete(ticket);
    ctx.revoke(pair.id);
    // A new sign-in may have verified this registration without opening
    // Personal. End those sessions too, keeping the registration for re-verification.
    if (typeof removed.registration === "string") ctx.endRegistrationSessions(removed.registration);
    return finish(pair.id);
  }
  return (ctx: Context, action: keyof typeof deviceFields, body: Record<string, unknown>) =>
    atomic(() => execute(ctx, action, body));
}
