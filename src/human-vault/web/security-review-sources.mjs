import { inspectCredentialHealth } from "./credential-health.mjs";

export class ReviewSourceChanged extends Error {
  constructor() {
    super("A vault in this security review changed or became unavailable");
  }
}

function revisionSnapshot(source, rows) {
  if (!Array.isArray(rows) || typeof source.revisionOf !== "function") throw new ReviewSourceChanged();
  const seen = new Set();
  const revisions = rows.map(row => {
    if (typeof row?.id !== "string" || !row.id || seen.has(row.id)) throw new ReviewSourceChanged();
    seen.add(row.id);
    const revision = source.revisionOf(row);
    if (typeof revision !== "string" || !revision) throw new ReviewSourceChanged();
    return [row.id, revision];
  });
  revisions.sort(([left], [right]) => left < right ? -1 : left > right ? 1 : 0);
  return JSON.stringify(revisions);
}

// Sources keep their own keys and authority checks. The combined scanner only
// holds decrypted passwords inside inspectCredentialHealth for this one scan.
// A failed check discards the whole candidate result, including reuse links.
export async function inspectReviewSources(sources, catalog, active) {
  if (!active() || !sources.length || new Set(sources.map(source => source.id)).size !== sources.length) {
    throw new ReviewSourceChanged();
  }
  const entries = [];
  const owners = new WeakMap();
  const snapshots = new Map();
  for (const source of sources) {
    if (!source.id || typeof source.revisions !== "function" ||
        !await source.verify() || !active()) throw new ReviewSourceChanged();
    const rows = await source.read();
    if (!active() || !Array.isArray(rows)) throw new ReviewSourceChanged();
    snapshots.set(source, revisionSnapshot(source, rows));
    const seen = new Set();
    for (const row of rows) {
      if (!row?.id || seen.has(row.id)) throw new ReviewSourceChanged();
      seen.add(row.id);
      const scoped = { ...row, vaultId: source.id };
      owners.set(scoped, { source, row });
      entries.push(scoped);
    }
  }
  const findings = await inspectCredentialHealth(entries, catalog, entry => {
    const owner = owners.get(entry);
    if (!owner) throw new ReviewSourceChanged();
    return owner.source.open(owner.row);
  }, active);
  if (!active() || !findings) throw new ReviewSourceChanged();
  for (const source of sources) {
    const latest = await source.revisions();
    if (!active() || revisionSnapshot(source, latest) !== snapshots.get(source)) {
      throw new ReviewSourceChanged();
    }
    if (!await source.verify() || !active()) throw new ReviewSourceChanged();
  }
  return { entries, findings };
}
