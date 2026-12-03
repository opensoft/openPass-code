const byId = id => document.getElementById(id);
const route = "/v1/travel/managed";
const removal = "Affected browsers remove their offline copy and unsynced edits when they connect. Sync local edits before applying this restriction.";

export function createTravelControls({ api, run, apply, status }) {
  let current;

  function render(policy) {
    current = policy;
    byId("travel-settings").hidden = !policy;
    byId("admin-travel").hidden = !policy?.canManage;
    byId("personal-travel-toggle").textContent = policy?.personal ? "Turn off personal travel" : "Turn on personal travel";
    byId("managed-travel-note").hidden = !policy?.managed;
    if (!policy?.canManage) {
      byId("admin-travel").open = false;
      byId("managed-travel-members").replaceChildren();
    }
  }

  byId("personal-travel-toggle").onclick = run(async () => {
    if (!current) return;
    const enabled = !current.personal;
    if (enabled && !confirm("Turn on personal travel? " + removal)) return;
    const policy = await api("/v1/travel/personal", { method: "PUT", payload: { enabled } });
    await apply(policy);
  }, "Could not update personal travel.");

  async function loadMembers(active) {
    if (!current?.canManage) return;
    const members = await api(route);
    if (!active()) return;
    const rows = members.map(({ subject, enabled }) => {
      const row = document.createElement("li");
      const button = document.createElement("button");
      button.type = "button";
      button.textContent = (enabled ? "Turn off managed travel for " : "Turn on managed travel for ") + subject;
      button.onclick = run(async current => {
        if (!enabled && !confirm("Turn on managed travel for this member? " + removal)) return;
        const saved = await api(route, { method: "PUT", payload: { subject, enabled: !enabled } });
        await apply(saved.policy);
        if (current()) await loadMembers(current).catch(() => {});
        if (current()) {
          status(enabled ? "Managed travel turned off for " + subject + "." : "Managed travel turned on for " + subject + ".");
          byId("refresh-managed-travel").focus();
        }
      }, "Could not update managed travel.");
      row.append(button);
      return row;
    });
    byId("managed-travel-members").replaceChildren(...rows);
  }

  const load = run(loadMembers, "Could not load managed travel settings.");
  byId("refresh-managed-travel").onclick = load;
  byId("admin-travel").ontoggle = () => { if (byId("admin-travel").open) void load(); };
  return { render };
}
