import { createHash, createHmac, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import type { Actor } from "./store.ts";
import type { WalletPreview } from "./wallet-passkeys.ts";
import { walletSite } from "./web/wallet-reference.mjs";

export const lookupVersion = "passkey-lookup.v1";
type Operation = "lookup" | "confirm" | "link";
type Status = "available" | "no-match" | "selection-required" | "reference-unavailable" | "locked" | "unavailable";
type Query = { version: typeof lookupVersion; correlationId: string; operation: Operation;
  origin: string; binding?: string; reference?: string };
type Answer = { version: typeof lookupVersion; correlationId: string;
  status: Status | "confirmed" | "approved"; expiresAt?: number; binding?: string; reference?: string };
export type WalletLookup = {
  capabilities: readonly string[];
  enrolled: (actor: Actor) => boolean;
  request: (actor: Actor, query: Query, signal: AbortSignal) => Promise<unknown>;
  use: WalletPreview;
};

const opaquePattern = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/;
const statuses = new Set<Status>(["available", "no-match", "selection-required", "reference-unavailable", "locked", "unavailable"]);
const validity = 60_000;
const recentLimit = 24;
export function opaque(value: unknown): value is string {
  return typeof value === "string" && opaquePattern.test(value);
}
export function accountBinding(origin: string, value: string, itemVersion: number) {
  return "a." + createHash("sha256").update(JSON.stringify([origin, value, itemVersion])).digest("base64url");
}
export function lookupReferenceBinding(digest: string, itemVersion: number) {
  return "l." + createHash("sha256").update(JSON.stringify([digest, itemVersion])).digest("base64url");
}

export function lookupOrigin(value: unknown): value is string {
  return typeof value === "string" && walletSite(value) === value;
}

function validAnswer(raw: unknown, query: Query, now: number): Answer | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const result = raw as Answer;
  if (result.version !== query.version || result.correlationId !== query.correlationId) return null;
  const extra = Object.keys(result).filter(key => !["version", "correlationId", "status"].includes(key));
  if (result.status === "confirmed" || result.status === "approved") {
    const field = result.status === "confirmed" ? "binding" : "reference";
    if (query.operation !== (field === "binding" ? "confirm" : "link") || extra.length !== 1 ||
        extra[0] !== field || !opaque(result[field])) return null;
    return { version: query.version, correlationId: query.correlationId, status: result.status, [field]: result[field] };
  }
  if (!statuses.has(result.status)) return null;
  const expiring = result.status === "available" || result.status === "no-match" || result.status === "reference-unavailable";
  if (expiring && query.operation !== "lookup") return null;
  if (expiring || extra.length) {
    const expiry = result.expiresAt;
    if (extra.length !== 1 || extra[0] !== "expiresAt" || typeof expiry !== "number" ||
        !Number.isSafeInteger(expiry) || expiry <= now || expiry > now + validity) return null;
    return { version: query.version, correlationId: query.correlationId, status: result.status, expiresAt: expiry };
  }
  return { version: query.version, correlationId: query.correlationId, status: result.status };
}

export function createWalletLookup(provider: WalletLookup | undefined, clock: () => number) {
  const rate = new WeakMap<object, { until: number; count: number }>();
  const secret = randomBytes(32);

  function enabled(actor: Actor) {
    try {
      if (!provider) return false;
      const { capabilities } = provider;
      return Array.isArray(capabilities) && capabilities.every(value => typeof value === "string")
        && capabilities.includes(lookupVersion) && provider.enrolled({ ...actor }) === true;
    } catch { return false; }
  }

  async function request(session: object, actor: Actor, query: Omit<Query, "version" | "correlationId">) {
    const input: Query = { version: lookupVersion, correlationId: randomUUID(), ...query };
    const unavailable: Answer = { version: lookupVersion, correlationId: input.correlationId, status: "unavailable" };
    if (!provider || !enabled(actor)) return unavailable;
    const now = clock();
    const existing = rate.get(session);
    const window = existing && existing.until > now ? existing : { until: now + validity, count: 0 };
    if (window.count >= recentLimit) return unavailable;
    window.count++;
    rate.set(session, window);
    const signal = AbortSignal.timeout(query.operation === "lookup" ? 2500 : 90_000);
    const deadline = new Promise(resolve => signal.addEventListener("abort", () => resolve(null), { once: true }));
    try {
      const response = await Promise.race([provider.request({ ...actor }, input, signal), deadline]);
      return validAnswer(response, input, clock()) ?? unavailable;
    } catch { return unavailable; }
  }

  function mac(context: unknown[], digest: string, until: number) {
    return createHmac("sha256", secret).update(JSON.stringify([context, digest, until])).digest("base64url");
  }
  function permit(context: unknown[], digest: string) {
    const until = clock() + validity;
    return { until, proof: mac(context, digest, until) };
  }
  function permitted(context: unknown[], digest: string, until: unknown, proof: unknown) {
    return typeof until === "number" && Number.isSafeInteger(until) && until > clock()
      && opaque(proof) && timingSafeEqual(Buffer.from(proof), Buffer.from(mac(context, digest, until)));
  }

  return { enabled, request, permit, permitted };
}
