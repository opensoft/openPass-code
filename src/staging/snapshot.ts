import { createHash } from "node:crypto";
import { createLocalJWKSet, jwtVerify } from "jose";
import type { GrantResolver, IdentityConfig } from "../auth/index.ts";
import { ID_PATTERN } from "../api/http.ts";
import { transaction } from "../storage/store.ts";
import type { Store } from "../storage/store.ts";
import { BROKER_AUDIENCE, SNAPSHOT_AGE_MS, SNAPSHOT_TYPE, STAGING_DESTINATION, STAGING_ENVIRONMENT } from "./profile.ts";

export function signedSnapshotResolver(
  db: Store, ids: IdentityConfig, readSnapshot: (signal: AbortSignal) => Promise<string>, clock = Date.now,
): GrantResolver {
  const key = createLocalJWKSet(ids.grantJwks);
  const authority = JSON.stringify([ids.grantIssuer, ids.holderRef, ids.walletRef, ids.tenantId, ids.compositionId]);
  return async (reference, signal) => {
    const token = await readSnapshot(signal);
    if (token.length > 24_576) throw new Error("Snapshot exceeds limit");
    const { payload, protectedHeader } = await jwtVerify(token, key, {
      algorithms: ["ES256"], issuer: ids.grantIssuer, subject: ids.holderRef, audience: BROKER_AUDIENCE,
      requiredClaims: ["exp", "iat"], currentDate: new Date(clock()),
    });
    const { observed_at: observedAt, revision, exp, active } = payload;
    if (protectedHeader.typ !== SNAPSHOT_TYPE || payload.aud !== BROKER_AUDIENCE
      || payload.tenant_id !== ids.tenantId || payload.composition_id !== ids.compositionId
      || payload.environment !== STAGING_ENVIRONMENT || payload.destination !== STAGING_DESTINATION
      || typeof observedAt !== "number" || !Number.isSafeInteger(observedAt) || observedAt < 0
      || typeof revision !== "number" || !Number.isSafeInteger(revision) || revision < 0
      || payload.iat !== Math.floor(observedAt / 1000)
      || exp !== Math.floor((observedAt + SNAPSHOT_AGE_MS) / 1000)) throw new Error("Invalid snapshot");
    const expiresAt = exp * 1000;
    let grant: { reference: string; assertion: string } | null = null;
    let digest = "";
    if (active !== null) {
      if (!active || typeof active !== "object" || Array.isArray(active)) throw new Error("Invalid active grant");
      const { reference, assertion } = active as Record<string, unknown>;
      if (Object.keys(active).length !== 2 || typeof reference !== "string" || !ID_PATTERN.test(reference)
        || typeof assertion !== "string" || assertion.length > 16_384
        || !/^[\w-]+\.[\w-]+\.[\w-]+$/.test(assertion)) throw new Error("Invalid active grant");
      grant = { reference, assertion };
      digest = createHash("sha256").update(reference + "." + assertion.split(".")[1]).digest("hex");
    }
    return transaction(db, () => {
      signal.throwIfAborted();
      const now = clock();
      if (!Number.isSafeInteger(now) || observedAt > now || expiresAt <= now) throw new Error("Stale snapshot");
      const previous = db.prepare("SELECT authority, revision, observed_at, digest FROM phase2_grant_watermark WHERE singleton=1").get();
      if (previous && (previous.authority !== authority || revision < Number(previous.revision)
        || observedAt < Number(previous.observed_at)
        || (revision === previous.revision && previous.digest !== digest))) throw new Error("Snapshot rollback or conflicting revision");
      db.prepare(`INSERT INTO phase2_grant_watermark(singleton,authority,revision,observed_at,digest)
        VALUES(1,?,?,?,?) ON CONFLICT(singleton) DO UPDATE SET revision=excluded.revision,
        observed_at=excluded.observed_at,digest=excluded.digest`).run(authority, revision, observedAt, digest);
      return grant?.reference === reference
        ? { assertion: grant.assertion, eligibilityExpiresAt: expiresAt, sourceRevision: revision } : null;
    });
  };
}

export function grantSourceIsCurrent(db: Store, grant: { eligibilityExpiresAt?: number; sourceRevision?: number }, now: number) {
  if (grant.eligibilityExpiresAt !== undefined && grant.eligibilityExpiresAt <= now) return false;
  if (grant.sourceRevision === undefined) return true;
  const current = db.prepare("SELECT revision FROM phase2_grant_watermark WHERE singleton=1").get();
  return current?.revision === grant.sourceRevision;
}
