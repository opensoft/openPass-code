
import { openItemSummary, sealItem } from "./crypto.mjs";

export class OfflineRequestError extends Error {
  constructor(status, options) {
    super("Offline vault request failed", options);
    this.status = status;
  }
}

async function request(path, { body, csrf } = {}) {
  let response;
  try {
    response = await fetch(path, {
      cache: "no-store", redirect: "manual", signal: AbortSignal.timeout(5000),
      ...(body && { method: "PUT", body: JSON.stringify(body), headers: {
        "content-type": "application/json", "x-csrf-token": csrf, "x-openpass-write": "offline",
      } }),
    });
  } catch (cause) {
    throw new OfflineRequestError(null, { cause });
  }
  if (!response.ok) throw new OfflineRequestError(response.status);
  return response.json();
}

export async function checkConnection() {
  let session;
  try {
    session = await request("/v1/session");
  } catch (error) {
    if (error instanceof OfflineRequestError && error.status === null) return null;
    throw error;
  }
  return { csrf: session.csrf, vault: await request("/v1/vault") };
}

const itemsPath = vault => "/v1/vault/" + vault + "/items";

export async function readOfflineRows(vault, key) {
  const rows = await request(itemsPath(vault));
  const active = rows.filter(row => row.envelope && !row.archived && !row.hasAttachment);
  const summaries = await Promise.all(active.map(row => openItemSummary(key, vault, row.id, row)));
  return active.filter((_, index) => summaries[index].type === "login");
}

export async function sealDraft(key, vault, id, expectedVersion, record) {
  return { id, expectedVersion, envelope: await sealItem(key, vault, id, expectedVersion + 1, record) };
}

export const draftVersion = draft => ({ version: draft.expectedVersion + 1, envelope: draft.envelope });

export async function synchronizeDrafts(snapshot, connection, save, active) {
  if (connection?.vault?.id !== snapshot.vault.id) throw new OfflineRequestError(403);
  const { csrf, vault: { id: vault } } = connection;
  for (const draft of [...snapshot.drafts]) {
    if (!active()) return;
    if (draft.conflict) continue;
    // Freeze this ciphertext before the first request. A retry after an interrupted reply sends identical bytes.
    draft.submitted = true;
    await save(snapshot);
    if (!active()) return;
    try {
      const { version } = await request(itemsPath(vault) + "/" + draft.id, {
        csrf, body: { expectedVersion: draft.expectedVersion, envelope: draft.envelope },
      });
      if (version !== draft.expectedVersion + 1) throw new Error("Unexpected synchronized revision");

      const known = snapshot.rows.find(item => item.id === draft.id);
      if (!known || known.version < version) {
        snapshot.rows = [...snapshot.rows.filter(item => item.id !== draft.id),
          { id: draft.id, ...draftVersion(draft) }];
      }
      snapshot.drafts = snapshot.drafts.filter(item => item.id !== draft.id);
    } catch (error) {
      if (!(error instanceof OfflineRequestError && error.status === 409)) throw error;
      draft.conflict = true;
    }
    await save(snapshot);
  }
}
