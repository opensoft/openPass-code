import { inspectCredentialHealth } from "./credential-health.mjs";

export class ReviewSourceChanged extends Error {
  constructor() {
    super("A vault in this security review changed or became unavailable");
  }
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
  for (const source of sources) {
    if (!source.id || !await source.verify() || !active()) throw new ReviewSourceChanged();
    const rows = await source.read();
    if (!active() || !Array.isArray(rows)) throw new ReviewSourceChanged();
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
    if (!await source.verify() || !active()) throw new ReviewSourceChanged();
  }
  return { entries, findings };
}
