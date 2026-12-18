
import { AttachmentError, attachmentFileLimit, openAttachment, openItemSummary, sealAttachment, sealItem } from "./crypto.mjs";
import { travelExcludes, travelPolicyFromDenial } from "./offline-cache.mjs";

export class OfflineRequestError extends Error {
  constructor(status, options) {
    super("Offline vault request failed", options);
    this.status = status;
  }
}

export class OfflineAccessDisabledError extends OfflineRequestError {
  constructor() { super(403); }
}

export class TravelAccessError extends OfflineRequestError {
  constructor(policy) {
    super(423);
    this.policy = policy;
  }
}

async function request(path, { method = "GET", body, csrf, proof, vault } = {}) {
  const headers = new Headers();
  if (vault) headers.set("x-openpass-vault", vault);
  if (body !== undefined) headers.set("content-type", "application/json");
  if (csrf) headers.set("x-csrf-token", csrf);
  if (proof) headers.set("x-openpass-device", proof);
  if (method === "PUT") headers.set("x-openpass-write", "offline");
  let response;
  try {
    response = await fetch(path, {
      cache: "no-store", redirect: "manual", signal: AbortSignal.timeout(5000), method, headers,
      ...(body !== undefined && { body: JSON.stringify(body) }),
    });
  } catch (cause) {
    throw new OfflineRequestError(null, { cause });
  }
  if (response.status === 423) throw new TravelAccessError(travelPolicyFromDenial(response));
  if (!response.ok) throw new OfflineRequestError(response.status);
  return response.json();
}

export function readTravelPolicy(csrf) {
  return request("/v1/travel", { csrf });
}

export async function checkConnection(snapshot, csrf) {
  let session;
  try {
    session = await request("/v1/session", { csrf });
  } catch (error) {
    if (error instanceof OfflineRequestError && error.status === null) return null;
    throw error;
  }
  if (session.browserOfflineAccessDisabled === true) throw new OfflineAccessDisabledError();
  const travel = await readTravelPolicy(session.csrf);
  if (travel.restricted || travelExcludes(snapshot, travel)) throw new TravelAccessError(travel);
  return { csrf: session.csrf, travel, vault: await request("/v1/vault", { csrf: session.csrf }) };
}

const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
function requireId(id) {
  if (typeof id !== "string" || id.length !== 36 || !uuidPattern.test(id)) throw new OfflineRequestError(400);
  return id;
}

export function listOfflineDevices(vault) {
  return request("/v1/offline-devices", { vault: requireId(vault) });
}

export function enrollOfflineDevice({ csrf, vault }) {
  return request("/v1/offline-devices", { method: "POST", csrf, vault: requireId(vault.id), body: {} });
}

export function removeOfflineDevice({ csrf, vault }, device) {
  return request("/v1/offline-devices/remove", {
    method: "POST", csrf, vault: requireId(vault.id), body: { device: requireId(device) },
  });
}

export async function checkOfflineDevice(vault, device) {
  if (!device?.proof) return false;
  try {
    const current = await request("/v1/offline-devices/current", { vault: requireId(vault), proof: device.proof });
    return current.id === device.id;
  } catch (error) {
    if (error instanceof OfflineRequestError && error.status === 403) return false;
    throw error;
  }
}

const itemsPath = vault => "/v1/vault/" + encodeURIComponent(requireId(vault)) + "/items";
const itemPath = (vault, item) => itemsPath(vault) + "/" + encodeURIComponent(requireId(item));

export async function readOfflineRows(vault, key, active) {
  const rows = await request(itemsPath(vault));
  const current = rows.filter(row => row.envelope && !row.archived);
  const summaries = await Promise.all(current.map(row => openItemSummary(key, vault, row.id, row)));
  const eligible = current.filter((row, index) => row.hasAttachment || summaries[index].type !== "document");
  const attachments = eligible.filter(row => row.hasAttachment);
  // Start each request's timeout when it can use a browser connection.
  const batchSize = 4;
  for (let offset = 0; offset < attachments.length && active(); offset += batchSize) {
    await Promise.all(attachments.slice(offset, offset + batchSize).map(async row => {
      row.attachment = await request(itemPath(vault, row.id) + "/attachment/" + row.version);
    }));
  }
  return eligible;
}

export async function sealDraft(key, vault, id, expectedVersion, record, source) {
  const version = expectedVersion + 1;
  const envelope = await sealItem(key, vault, id, version, record);
  const draft = { id, expectedVersion, envelope };
  if (!source) return draft;
  const local = source instanceof File;
  if (local && source.size > attachmentFileLimit) throw new AttachmentError("Choose a file up to 1 MiB.");
  const file = local
    ? { name: source.name, data: new Uint8Array(await source.arrayBuffer()) }
    : await openAttachment(key, vault, source.id, source.version, source.attachment);
  try {
    return { ...draft, attachment: await sealAttachment(key, vault, id, version, file) };
  } finally {
    file.data.fill(0);
  }
}

export const draftVersion = draft => ({ version: draft.expectedVersion + 1, envelope: draft.envelope,
  ...(draft.attachment && { attachment: draft.attachment, hasAttachment: true }) });

export async function synchronizeDrafts(snapshot, connection, save, active) {
  if (connection?.vault?.id !== snapshot.vault.id || !snapshot.device?.proof) throw new OfflineRequestError(403);
  const { csrf, vault: { id: vault } } = connection;
  for (const draft of [...snapshot.drafts]) {
    if (!active()) return;
    if (draft.conflict) continue;
    // Freeze this ciphertext before the first request. A retry after an interrupted reply sends identical bytes.
    draft.submitted = true;
    await save(snapshot);
    if (!active()) return;
    try {
      const envelope = draft.attachment ? { ...draft.envelope, attachment: draft.attachment } : draft.envelope;
      const { version } = await request(itemPath(vault, draft.id), {
        method: "PUT", csrf, proof: snapshot.device.proof,
        body: { expectedVersion: draft.expectedVersion, envelope },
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
