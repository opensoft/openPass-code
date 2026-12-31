import type { FindingReason, FindingRecord } from "./finding.ts";

export const findingReasons = ["compromised", "reused", "weak", "missingTwoFactor",
  "recoveryReadiness"] as const satisfies readonly FindingReason[];

export interface SecuritySummary {
  state: "empty" | "findings" | "incomplete" | "clear";
  eligible: number;
  affected: number;
  counts: Record<FindingReason, number>;
  unknown: Record<FindingReason, number>;
  held: Record<FindingReason, number>;
  stale: Record<FindingReason, number>;
  lastSuccessfulCheck?: number;
  rows: readonly FindingRecord[];
}

const identity = ({ login }: FindingRecord) => JSON.stringify([login.vaultId, login.id]);
const counts = (): Record<FindingReason, number> => ({ compromised: 0, reused: 0, weak: 0,
  missingTwoFactor: 0, recoveryReadiness: 0 });

// Only current records in the selected, authorized scope enter this projection.
// A lost scope removes visibility; it never earns a completed-action credit.
export function summarizeFindings(records: readonly FindingRecord[], scopeRevision: number): SecuritySummary {
  const inScope = records.filter(row => row.scopeRevision === scopeRevision);
  const seen = new Set<string>();
  const duplicates = new Set<string>();
  for (const row of inScope) {
    const id = identity(row);
    if (seen.has(id)) duplicates.add(id);
    seen.add(id);
  }
  const rows = inScope.filter(row => !duplicates.has(identity(row)));
  const found = counts();
  const unknown = counts();
  const held = counts();
  const stale = counts();
  let affected = 0;
  let incomplete = false;
  let lastSuccessfulCheck = 0;
  for (const row of rows) {
    if (row.scanCompleteness !== "complete") incomplete = true;
    if (row.lastSuccessfulCheck !== undefined && row.lastSuccessfulCheck > lastSuccessfulCheck) {
      lastSuccessfulCheck = row.lastSuccessfulCheck;
    }
    let hasFinding = false;
    for (const reason of findingReasons) {
      const evidence = row.reasons[reason];
      if (evidence.status === "finding") {
        found[reason] += 1;
        hasFinding = true;
        if (!evidence.current) stale[reason] += 1;
      } else if (evidence.status === "unknown") {
        unknown[reason] += 1;
        incomplete = true;
      } else if (evidence.status === "held") {
        held[reason] += 1;
        incomplete = true;
      }
    }
    if (hasFinding) affected += 1;
  }
  return { state: !rows.length ? "empty" : affected ? "findings" : incomplete ? "incomplete" : "clear",
    eligible: rows.length, affected, counts: found, unknown, held, stale,
    ...(lastSuccessfulCheck ? { lastSuccessfulCheck } : {}), rows };
}
