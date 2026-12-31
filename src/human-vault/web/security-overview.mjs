const categories = {
  compromised: "compromised",
  reused: "reused",
  weak: "weak",
  missingTwoFactor: "missing2fa",
  recoveryReadiness: "recovery",
};

const identity = ({ vaultId, id }) => JSON.stringify([vaultId, id]);

function scopedRows(findings, scope, eligibleIds, checkedFlags) {
  const rows = new Map();
  for (const row of findings) {
    const id = identity(row);
    if (!scope.has(row.vaultId) || !eligibleIds.has(id)) continue;
    const reuseMembers = row.reuseMembers?.filter(member => scope.has(member.vaultId) &&
      eligibleIds.has(identity(member))) ?? [];
    const distinctMembers = [...new Map(reuseMembers.map(member =>
      [identity(member), { vaultId: member.vaultId, id: member.id }])).values()];
    const flags = [...new Set(row.flags.filter(flag => checkedFlags.has(flag) &&
      (flag !== "reused" || distinctMembers.length >= 2)))];
    if (!flags.length) continue;
    const current = rows.get(id);
    if (current) {
      current.flags = [...new Set([...current.flags, ...flags])];
      if (flags.includes("weak") && row.weakReason) current.weakReason = row.weakReason;
      if (flags.includes("reused")) current.reuseMembers = distinctMembers;
    } else {
      rows.set(id, { vaultId: row.vaultId, id: row.id, title: row.title,
        service: row.service ?? row.title, username: row.username ?? "", flags,
        ...(flags.includes("weak") && row.weakReason ? { weakReason: row.weakReason } : {}),
        ...(flags.includes("reused") ? { reuseMembers: distinctMembers } : {}) });
    }
  }
  return [...rows.values()];
}

// Only the caller's currently unlocked, permitted vaults can contribute. A
// narrowed selection never silently expands after that vault loses access.
export function securityOverview({ vaults, eligible, findings, selectedVaultId = null, checkedAt,
  checkedCategories = ["weak", "reused"] }) {
  const available = vaults.filter(vault => vault.unlocked && vault.permitted);
  if (!available.length) return { state: vaults.some(vault => vault.unlocked)
    ? "no-authorized-vaults" : "all-locked" };
  const selected = selectedVaultId === null ? available : available.filter(vault => vault.id === selectedVaultId);
  if (!selected.length) return { state: vaults.some(vault => vault.id === selectedVaultId && !vault.permitted)
    ? "selected-unavailable" : "selected-locked" };
  const scope = new Set(selected.map(vault => vault.id));
  // A reduced all-vault scope is a visibility change, never a completed fix.
  // Do not retain names or findings from the unavailable vault in this view.
  const unavailableVaults = selectedVaultId === null
    ? vaults.filter(vault => !vault.unlocked || !vault.permitted).length : 0;
  if (!checkedAt) return { state: "unknown", scope: selected.map(vault => vault.label), unavailableVaults };

  const eligibleIds = new Set(eligible.filter(row => scope.has(row.vaultId) && row.type === "login" &&
    !row.archived && !row.trashed && !row.restricted).map(identity));
  const checked = new Set(checkedCategories);
  const checkedFlags = new Set(Object.entries(categories).filter(([category]) => checked.has(category))
    .map(([, flag]) => flag));
  if (!checkedFlags.size) return { state: "unknown", scope: selected.map(vault => vault.label), unavailableVaults };
  const labels = new Map(selected.map(vault => [vault.id, vault.label]));
  const rows = scopedRows(findings, scope, eligibleIds, checkedFlags)
    .map(row => ({ ...row, vaultLabel: labels.get(row.vaultId) ?? "Other vault" }));
  const counts = Object.fromEntries(Object.entries(categories).map(([category, flag]) =>
    [category, checked.has(category) ? rows.filter(row => row.flags.includes(flag)).length : null]));
  const affected = rows.length;
  return {
    state: eligibleIds.size ? affected ? "findings" : "checked-categories-clear" : "empty",
    scope: selected.map(vault => vault.label),
    checkedAt,
    eligible: eligibleIds.size,
    affected,
    unavailableVaults,
    counts,
    coverage: Object.fromEntries(Object.keys(categories).map(category =>
      [category, checked.has(category) ? "checked" : "not-checked"])),
    rows,
  };
}
