import type { LoginRef, ScopedFindingInput } from "./finding-scope.ts";

export type FindingReason = "compromised" | "reused" | "weak" | "missingTwoFactor" |
  "recoveryReadiness";
export type ReasonStatus = "finding" | "clear" | "unknown" | "held" | "unsupported" | "external";

export interface ReasonEvidence {
  status: ReasonStatus;
  current: boolean;
  incidentIds?: readonly string[];
  heldSourceIds?: readonly string[];
}

export interface FindingRecord {
  scopeRevision: number;
  login: LoginRef;
  reasons: Record<FindingReason, ReasonEvidence>;
  scanCompleteness: "complete" | "incomplete" | "unknown";
  lastSuccessfulCheck?: number;
}

const key = ({ vaultId, id }: LoginRef) => JSON.stringify([vaultId, id]);
const scopeKey = (row: ScopedFindingInput) => JSON.stringify([row.scopeRevision,
  row.login.vaultId, row.login.id]);
const validRevision = (value: number) => Number.isSafeInteger(value) && value > 0;
const unknown = (): ReasonEvidence => ({ status: "unknown", current: false });
const reason = (status: ReasonStatus, current = true): ReasonEvidence => ({ status, current });

function scanReason(value: "finding" | "clear" | "unknown", complete: boolean,
  prior?: ReasonEvidence): ReasonEvidence {
  if (complete && value !== "unknown") return reason(value);
  // A partial or failed scan cannot clear an earlier known finding.
  return prior?.status === "finding" ? reason("finding", false) : unknown();
}

function reportReason(reports: ScopedFindingInput["reports"]): ReasonEvidence {
  const incidentIds = [...new Set(reports.filter(report => report.state === "confirmed" && report.incidentId)
    .map(report => report.incidentId!))];
  const heldSourceIds = [...new Set(reports.filter(report => report.state === "held")
    .map(report => report.sourceId))];
  if (incidentIds.length) return { status: "finding", current: true, incidentIds,
    ...(heldSourceIds.length ? { heldSourceIds } : {}) };
  if (heldSourceIds.length) return { status: "held", current: false, heldSourceIds };
  if (reports.length && reports.every(report => report.state === "clear")) return reason("clear");
  return unknown();
}

function factorReason(factor: ScopedFindingInput["protection"]["factor"]): ReasonEvidence {
  if (factor === "disabled") return reason("finding");
  if (factor === "enabled") return reason("clear");
  if (factor === "external") return reason("external");
  if (factor === "unsupported") return reason("unsupported");
  return unknown();
}

function recoveryReason(protection: ScopedFindingInput["protection"]): ReasonEvidence {
  if (protection.factor !== "enabled" && protection.factor !== "external") return unknown();
  const { recovery } = protection;
  if (recovery === "missing" || recovery === "low") return reason("finding");
  if (recovery === "ready") return reason("clear");
  if (recovery === "external") return reason("external");
  return unknown();
}

function priorFor(input: ScopedFindingInput, previous: readonly FindingRecord[]): FindingRecord | undefined {
  const matching = previous.filter(record => record.scopeRevision === input.scopeRevision &&
    key(record.login) === key(input.login) && record.login.revision === input.login.revision);
  return matching.length === 1 ? matching[0] : undefined;
}

// The caller supplies only its current, permitted scope. Missing identities are
// retired even if a previous review still held findings for them.
export function materializeFindings(scoped: readonly ScopedFindingInput[],
  previous: readonly FindingRecord[] = []): FindingRecord[] {
  const duplicates = new Set<string>();
  const seen = new Set<string>();
  for (const row of scoped) {
    const identity = scopeKey(row);
    if (seen.has(identity)) duplicates.add(identity);
    seen.add(identity);
  }
  return scoped.filter(row => validRevision(row.scopeRevision) && validRevision(row.login.revision) &&
    row.login.vaultId && row.login.id && !duplicates.has(scopeKey(row))).map(row => {
    const prior = priorFor(row, previous);
    const complete = row.scan.completeness === "complete";
    const successful = complete ? row.scan.checkedAt : row.scan.lastSuccessfulAt;
    const lastSuccessfulCheck = Math.max(prior?.lastSuccessfulCheck ?? 0,
      typeof successful === "number" && Number.isFinite(successful) && successful >= 0 ? successful : 0);
    return {
      scopeRevision: row.scopeRevision,
      login: { vaultId: row.login.vaultId, id: row.login.id, revision: row.login.revision },
      reasons: {
        compromised: reportReason(row.reports),
        reused: scanReason(row.scan.reused, complete, prior?.reasons.reused),
        weak: scanReason(row.scan.weak, complete, prior?.reasons.weak),
        missingTwoFactor: factorReason(row.protection.factor),
        recoveryReadiness: recoveryReason(row.protection),
      },
      scanCompleteness: row.scan.completeness,
      ...(lastSuccessfulCheck ? { lastSuccessfulCheck } : {}),
    };
  });
}
