const categories = {
  compromised: "compromised",
  reused: "reused",
  weak: "weak",
  missingTwoFactor: "missing2fa",
  recoveryReadiness: "recovery",
};

const identity = ({ vaultId, id }) => JSON.stringify([vaultId, id]);
const categoryFlags = Object.values(categories);

function scopedRows(findings, scope, eligibleIds) {
  const rows = new Map();
  for (const row of findings) {
    const id = identity(row);
    if (!scope.has(row.vaultId) || !eligibleIds.has(id)) continue;
    const flags = row.flags.filter(flag => flag !== "reused" ||
      new Set(row.reuseMembers?.filter(member => scope.has(member.vaultId) && eligibleIds.has(identity(member)))
        .map(identity)).size >= 2);
    if (!flags.length) continue;
    const current = rows.get(id);
    if (current) current.flags = [...new Set([...current.flags, ...flags])];
    else rows.set(id, { ...row, flags });
  }
  return [...rows.values()];
}

// Only the caller's currently unlocked, permitted vaults can contribute. A
// narrowed selection never silently expands after that vault loses access.
export function securityOverview({ vaults, eligible, findings, selectedVaultId = null, checkedAt }) {
  const available = vaults.filter(vault => vault.unlocked && vault.permitted);
  if (!available.length) return { state: vaults.some(vault => vault.unlocked)
    ? "no-authorized-vaults" : "all-locked" };
  const selected = selectedVaultId === null ? available : available.filter(vault => vault.id === selectedVaultId);
  if (!selected.length) return { state: vaults.some(vault => vault.id === selectedVaultId && !vault.permitted)
    ? "selected-unavailable" : "selected-locked" };
  const scope = new Set(selected.map(vault => vault.id));
  if (!checkedAt) return { state: "unknown", scope: selected.map(vault => vault.label) };

  const eligibleIds = new Set(eligible.filter(row => scope.has(row.vaultId) && row.type === "login" &&
    !row.archived && !row.trashed && !row.restricted).map(identity));
  const rows = scopedRows(findings, scope, eligibleIds);
  const counts = Object.fromEntries(Object.entries(categories).map(([category, flag]) =>
    [category, rows.filter(row => row.flags.includes(flag)).length]));
  const affected = rows.filter(row => categoryFlags.some(flag => row.flags.includes(flag))).length;
  return {
    state: eligibleIds.size ? affected ? "findings" : "checked-categories-clear" : "empty",
    scope: selected.map(vault => vault.label),
    checkedAt,
    eligible: eligibleIds.size,
    affected,
    counts,
    rows,
  };
}
