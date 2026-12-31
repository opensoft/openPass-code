import { joinFindingScope } from "./security-finding-scope.mjs";
import { materializeFindings } from "./security-finding.mjs";
import { summarizeFindings } from "./security-finding-summary.mjs";

const identity = ({ vaultId, id }) => JSON.stringify([vaultId, id]);

// The source scanner has already checked every included vault and item
// revision before this projection runs. Only weak and reused passwords have
// current evidence here. Breach, factor and recovery sources remain unknown.
export function reviewFindingSummary({ vaults, eligible, findings, selectedVaultId,
  checkedAt, scopeRevision }) {
  const time = checkedAt instanceof Date ? checkedAt.getTime() : NaN;
  if (!Number.isSafeInteger(scopeRevision) || scopeRevision < 1 || !Number.isFinite(time)) {
    throw new TypeError("Invalid security review revision");
  }
  const scopedVaults = vaults.map(row => ({ id: row.id, unlocked: row.unlocked,
    permitted: row.permitted && (!selectedVaultId || row.id === selectedVaultId) }));
  const activeVaults = new Set(scopedVaults.filter(row => row.unlocked && row.permitted).map(row => row.id));
  const activeLogins = eligible.filter(row => activeVaults.has(row.vaultId));
  const eligibleIds = new Set(activeLogins.map(identity));
  const flags = new Map();
  for (const row of findings) {
    const id = identity(row);
    if (!eligibleIds.has(id)) continue;
    const members = new Set((row.reuseMembers ?? []).filter(member =>
      activeVaults.has(member.vaultId) && eligibleIds.has(identity(member))).map(identity));
    const current = flags.get(id) ?? { weak: false, reused: false };
    current.weak ||= row.flags.includes("weak");
    current.reused ||= row.flags.includes("reused") && members.size >= 2;
    flags.set(id, current);
  }
  const logins = activeLogins.map(row => {
    const revision = row.version ?? row.revision;
    if (!Number.isSafeInteger(revision) || revision < 1) throw new TypeError("Invalid login revision");
    return { vaultId: row.vaultId, id: row.id, revision,
      archived: row.archived, trashed: row.trashed, restricted: row.restricted };
  });
  const scans = logins.map(login => {
    const current = flags.get(identity(login));
    return { login, scopeRevision, scanRevision: scopeRevision, completeness: "complete",
      weak: current?.weak ? "finding" : "clear", reused: current?.reused ? "finding" : "clear",
      checkedAt: time };
  });
  const joined = joinFindingScope({
    scope: { revision: scopeRevision, vaults: scopedVaults }, logins,
    scanSources: [...activeVaults].map(vaultId => ({ vaultId, revision: scopeRevision })),
    scans, sources: [], matches: [], services: [], protections: [], recoveries: [],
    currentDeviceId: "", now: time,
  });
  return summarizeFindings(materializeFindings(joined), scopeRevision);
}
