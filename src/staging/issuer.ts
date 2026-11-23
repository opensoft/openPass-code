import { randomUUID } from "node:crypto";
import { rename, rm, writeFile } from "node:fs/promises";
import { DatabaseSync } from "node:sqlite";
import type { JWTPayload } from "jose";
import { ID_PATTERN } from "../api/http.ts";
import { transaction } from "../storage/store.ts";
import type { StagingSigningKey } from "./key-signing.ts";
import { signStagingJwt } from "./key-signing.ts";
import { BROKER_AUDIENCE, SNAPSHOT_AGE_MS, SNAPSHOT_TYPE, STAGING_DESTINATION, STAGING_ENVIRONMENT, STAGING_GRANT_ISSUER, STAGING_OPERATION } from "./profile.ts";
import type { StagingBinding } from "./profile.ts";

interface IssuerBinding extends StagingBinding {
  grantId: string;
  issuedBy: string;
}

interface IssuerState {
  revision: number;
  issued_at: number | null;
  expires_at: number | null;
  revoked_at: number | null;
}

export function openStagingIssuer(path: string, config: IssuerBinding, key: StagingSigningKey, clock = Date.now) {
  const binding = {
    issuer: STAGING_GRANT_ISSUER, grantId: config.grantId, issuedBy: config.issuedBy,
    tenantId: config.tenantId, holderRef: config.holderRef, walletRef: config.walletRef,
    compositionId: config.compositionId, itemId: config.itemId,
  };
  if (Object.values(binding).some(value => typeof value !== "string" || !value || value.length > 512)
    || !ID_PATTERN.test(binding.grantId) || !ID_PATTERN.test(binding.itemId)) throw new Error("Invalid issuer enrollment");
  const db = new DatabaseSync(path, { timeout: 5000 });
  try {
    db.exec(`PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;
      CREATE TABLE IF NOT EXISTS qa_grant (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
        binding TEXT NOT NULL, revision INTEGER NOT NULL CHECK (revision BETWEEN 0 AND 2),
        issued_at INTEGER, expires_at INTEGER, revoked_at INTEGER
      ) STRICT`);
    transaction(db, () => {
      const frozen = JSON.stringify(binding);
      db.prepare("INSERT OR IGNORE INTO qa_grant(singleton, binding, revision) VALUES (1, ?, 0)").run(frozen);
      if (db.prepare("SELECT binding FROM qa_grant WHERE singleton=1").get()?.binding !== frozen) {
        throw new Error("Issuer database has a different enrollment");
      }
    });
  } catch (error) {
    db.close();
    throw error;
  }

  return {
    issue(expiresAt: number) {
      return transaction(db, () => {
        const now = clock();
        const issuedAt = Math.floor(now / 1000) * 1000;
        if (!Number.isSafeInteger(now) || now < 0 || !Number.isSafeInteger(expiresAt)
          || !Number.isFinite(new Date(expiresAt).valueOf()) || expiresAt % 1000 !== 0 || expiresAt <= now) throw new Error("Invalid grant lifetime");
        const result = db.prepare(`UPDATE qa_grant SET issued_at=?, expires_at=?, revision=1
          WHERE singleton=1 AND revision=0`).run(issuedAt, expiresAt);
        if (result.changes !== 1) throw new Error("Root grant is already issued");
      });
    },
    revoke() {
      return transaction(db, () => {
        const now = clock();
        if (!Number.isSafeInteger(now) || now < 0) throw new Error("Invalid revocation time");
        const result = db.prepare(`UPDATE qa_grant SET revoked_at=?, revision=2
          WHERE singleton=1 AND revision=1 AND issued_at<=?`).run(now, now);
        if (result.changes !== 1) throw new Error("No issued root grant to revoke");
      });
    },
    async snapshot() {
      const { state, observedAt } = transaction(db, () => {
        const state = db.prepare(`SELECT revision, issued_at, expires_at, revoked_at
          FROM qa_grant WHERE singleton=1`).get() as unknown as IssuerState | undefined;
        const observedAt = clock();
        if (!state || !Number.isSafeInteger(observedAt) || observedAt < 0
          || (state.issued_at !== null && observedAt < state.issued_at)
          || (state.revoked_at !== null && observedAt < state.revoked_at)) throw new Error("Cannot observe issuer state");
        return { state, observedAt };
      });
      const claims = {
        iss: binding.issuer, sub: binding.holderRef, aud: BROKER_AUDIENCE,
        tenant_id: binding.tenantId, composition_id: binding.compositionId,
        environment: STAGING_ENVIRONMENT, destination: STAGING_DESTINATION,
      };
      let active: { reference: string; assertion: string } | null = null;
      if (state.revision === 1 && state.issued_at !== null && state.expires_at !== null) {
        const assertion = await signStagingJwt(key, {
          ...claims, iat: state.issued_at / 1000, exp: state.expires_at / 1000,
          grant: {
            schema_version: 1, kind: "xfactory_wallet_grant", grant_id: binding.grantId,
            audience: { wallet_ref: binding.walletRef, holder_ref: binding.holderRef },
            scope: { acts: [STAGING_OPERATION], objects: [binding.itemId], authority_tier: "attest" },
            expires_at: new Date(state.expires_at).toISOString(), state: "active",
          },
        });
        active = { reference: binding.grantId, assertion };
      }
      const snapshot: JWTPayload = {
        ...claims,
        iat: Math.floor(observedAt / 1000),
        exp: Math.floor((observedAt + SNAPSHOT_AGE_MS) / 1000),
        revision: state.revision, observed_at: observedAt, active,
      };
      return signStagingJwt(key, snapshot, SNAPSHOT_TYPE);
    },
    close() { db.close(); },
  };
}

export async function publishGrantSnapshot(path: string, issuer: Pick<ReturnType<typeof openStagingIssuer>, "snapshot">) {
  const value = await issuer.snapshot();
  const temp = path + "." + randomUUID();
  try {
    await writeFile(temp, value, { mode: 0o600, flag: "wx" });
    await rename(temp, path);
  } finally {
    await rm(temp, { force: true });
  }
}
