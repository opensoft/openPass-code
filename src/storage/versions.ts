import { randomUUID } from "node:crypto";
import { Problem } from "../api/problems.ts";
import { appendAudit } from "./audit.ts";
import type { Store } from "./store.ts";
import { transaction } from "./store.ts";

export interface ChangeContext {
  tenant: string;
  actor: string;
  itemId: string;
  clock: () => number;
}

export interface StagedVersion {
  name: string;
  versionId: string;
  priorVersionId: string | null;
}

export type VersionChange = { label: string; name?: string } | { expectedVersion: string };

export function stageVersion(
  db: Store, context: ChangeContext, options: VersionChange,
): StagedVersion {
  return transaction(db, () => {
    let name: string;
    let priorVersionId: string | null;
    if ("label" in options) {
      name = options.name ?? `openpass-${randomUUID()}`;
      priorVersionId = null;
      const reserved = db.prepare(`INSERT INTO items(tenant,id,label,name,state) VALUES(?,?,?,?,'staged')
        ON CONFLICT(name) DO NOTHING`).run(context.tenant, context.itemId, options.label, name);
      if (reserved.changes !== 1) throw new Problem(409);
    } else {
      const item = db.prepare("SELECT name,version FROM items WHERE tenant=? AND id=? AND state='active'")
        .get(context.tenant, context.itemId);
      if (!item || item.version !== options.expectedVersion) throw new Problem(409);
      name = String(item.name);
      priorVersionId = options.expectedVersion;
    }
    const versionId = randomUUID();
    db.prepare("INSERT INTO versions(tenant,item_id,id,state) VALUES(?,?,?,'staged')")
      .run(context.tenant, context.itemId, versionId);
    appendAudit(db, {
      ...context, action: priorVersionId === null ? "enroll" : "rotate", outcome: "admitted", detail: "staged", versionId,
    });
    return { name, versionId, priorVersionId };
  });
}

export function recordBackendVersion(db: Store, context: ChangeContext, stage: StagedVersion, backendVersion: string): void {
  if (!/^[A-Za-z0-9-]{1,128}$/.test(backendVersion)) throw new Problem(503);
  const result = db.prepare(`UPDATE versions SET backend_version=?
    WHERE tenant=? AND item_id=? AND id=? AND state='staged' AND backend_version IS NULL`)
    .run(backendVersion, context.tenant, context.itemId, stage.versionId);
  if (result.changes !== 1) throw new Problem(503);
}

export function failVersion(db: Store, context: ChangeContext, stage: StagedVersion, detail: string): void {
  transaction(db, () => {
    const unconfirmed = detail === "write_unconfirmed";
    const change = db.prepare("UPDATE versions SET state=? WHERE tenant=? AND item_id=? AND id=? AND state='staged'")
      .run(unconfirmed ? "write_unconfirmed" : "failed", context.tenant, context.itemId, stage.versionId);
    if (change.changes !== 1) return;
    appendAudit(db, {
      ...context, action: stage.priorVersionId === null ? "enroll" : "rotate", outcome: unconfirmed ? "unknown" : "failed", detail, versionId: stage.versionId,
    });
  });
}

export function activateVersion(db: Store, context: ChangeContext, stage: StagedVersion): void {
  transaction(db, () => {
    const { tenant, itemId } = context;
    const version = db.prepare(`UPDATE versions SET state='active'
      WHERE tenant=? AND item_id=? AND id=? AND state='staged' AND backend_version IS NOT NULL`)
      .run(tenant, itemId, stage.versionId);
    if (version.changes !== 1) throw new Problem(503);
    const selected = db.prepare(`UPDATE items SET version=?,state='active'
      WHERE tenant=? AND id=? AND version IS ? AND state=?`).run(
      stage.versionId, tenant, itemId, stage.priorVersionId, stage.priorVersionId === null ? "staged" : "active",
    );
    if (selected.changes !== 1) throw new Problem(409);
    if (stage.priorVersionId) {
      const retired = db.prepare("UPDATE versions SET state='retired' WHERE tenant=? AND item_id=? AND id=? AND state='active'")
        .run(tenant, itemId, stage.priorVersionId);
      if (retired.changes !== 1) throw new Problem(503);
    }
    appendAudit(db, {
      ...context, action: stage.priorVersionId === null ? "enroll" : "rotate", outcome: "succeeded", versionId: stage.versionId,
      detail: stage.priorVersionId === null ? "activated" : "retirement_pending",
    });
  });
}
