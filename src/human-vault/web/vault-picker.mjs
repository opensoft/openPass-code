// Directory entries describe navigation only. The destination loads its own
// current permissions and always starts locked.
const element = (tag, text, className) => {
  const node = document.createElement(tag);
  if (text) node.textContent = text;
  if (className) node.className = className;
  return node;
};

function section(title, hint) {
  const heading = element("h3", title);
  const list = element("ul", "", "vault-list");
  const container = element("section", "", "vault-section");
  container.append(heading, list, element("p", hint));
  return { container, heading, list };
}

function addChoice(list, label, detail, selected, choose) {
  const item = element("li");
  const button = element("button", "", "vault-choice");
  button.type = "button";
  button.append(element("strong", label), element("span", selected ? "Selected" : detail));
  if (selected) button.setAttribute("aria-current", "true");
  button.onclick = choose;
  item.append(button);
  list.append(item);
}

export function createVaultPicker({ api, onError, switchVault }) {
  const dialog = document.getElementById("vaults-view");
  const directory = document.getElementById("vault-directory");
  const status = document.getElementById("directory-status");
  let generation = 0;

  function clear() {
    generation++;
    directory.replaceChildren();
    status.textContent = "";
  }

  dialog.addEventListener("close", () => {
    if (!dialog.open) clear();
  });

  async function load(selectedId) {
    clear();
    const request = generation;
    const active = () => dialog.open && request === generation;
    const choose = id => () => {
      if (!active()) return;
      dialog.close();
      if (id !== selectedId) switchVault(id);
    };
    const personal = section("Private", "Only you control your Personal vault.");
    addChoice(personal.list, "Personal", "Switch to Personal", selectedId === null, choose(null));
    directory.append(personal.container);
    status.textContent = "Checking your memberships…";
    try {
      const { family, businesses, shared } = await api("/v1/vault-directory");
      if (!active()) return;
      if (family) personal.heading.textContent = "Family · " + family;
      const groups = document.createDocumentFragment();
      const addShared = (target, vault) => {
        const title = (vault.group || "Shared vault") + " · " + vault.id.slice(-8);
        addChoice(target.list, title, vault.role, vault.id === selectedId, choose(vault.id));
      };
      for (const business of businesses) {
        const hint = business.vaults.length || business.employee ? "Shared access follows your group permissions." : "No shared vaults assigned.";
        const group = section("Business · " + business.id, hint);
        if (business.employee) {
          const target = "employee:" + business.id;
          addChoice(group.list, "Employee", "Company owned", target === selectedId, choose(target));
        }
        for (const vault of business.vaults) addShared(group, vault);
        groups.append(group.container);
      }
      if (shared.length) {
        const other = section("Other shared vaults", "Access is granted separately for each vault.");
        for (const vault of shared) addShared(other, vault);
        groups.append(other.container);
      }
      directory.append(groups);
      status.textContent = "";
    } catch (error) {
      if (!active()) return;
      status.textContent = "Could not check memberships. Close Vaults and reopen it to retry.";
      onError(error);
    }
  }

  return { load, clear };
}
