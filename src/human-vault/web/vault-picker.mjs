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
  button.append(element("strong", label), element("span", detail));
  if (selected) button.setAttribute("aria-current", "true");
  button.onclick = choose;
  item.append(button);
  list.append(item);
  return button;
}

function directoryRow(kind, title, detail, sample = false) {
  const row = element("span", "", "directory-row");
  const icon = document.getElementById("directory-icons").content.querySelector('[data-icon="' + kind + '"]');
  row.append(icon.cloneNode(true), element("strong", title));
  if (sample) row.append(element("span", "Sample", "sample-tag"));
  else if (detail) row.append(element("span", detail, "membership-name"));
  return row;
}

// Samples are display-only. They never use addChoice or receive a vault ID.
function groupedDirectory({ family, businesses, organizations = [] }, samples, addDestinations, hasPersonal) {
  const groups = document.createDocumentFragment();
  if (family && !hasPersonal) groups.append(directoryRow("family", "Family", family));
  else if (!family && samples) groups.append(directoryRow("family", "Family", "", true));
  function group(title, kind, members, example) {
    if (!members.length && !samples) return;
    const block = element("section", "", "directory-group");
    const list = element("ul", "", "directory-card");
    block.append(element("h2", title), list);
    for (const member of members) {
      const item = element("li");
      const vaults = element("ul", "", "vault-list");
      const employee = addDestinations(vaults, member, kind === "company");
      if (employee) {
        const label = employee.querySelector("strong");
        label.replaceWith(directoryRow(kind, label.textContent));
      } else {
        item.append(directoryRow(kind, member.id, vaults.childElementCount ? "" : "No vaults assigned"));
      }
      if (vaults.childElementCount) item.append(vaults);
      list.append(item);
    }
    if (samples && !members.some(member => member.id === example)) {
      const item = element("li");
      item.append(directoryRow(kind, example, "", true));
      list.append(item);
    }
    groups.append(block);
  }
  group("Companies", "company", businesses, "Company A");
  group("Organizations", "organization", organizations, "Organization B");
  return groups;
}

export function createVaultPicker({ api, onError, switchVault, home = false, grouped = false, samples = false }) {
  const dialog = document.getElementById("vaults-view");
  const directory = document.getElementById(home ? "home-directory" : "vault-directory");
  const status = document.getElementById(home ? "home-status" : "directory-status");
  const retry = home && document.getElementById("retry-directory");
  let generation = 0;

  // Label the existing Personal controls in place. Moving or duplicating the
  // buttons when a directory reply arrives would disrupt keyboard focus.
  function labelPersonal(family) {
    const context = document.getElementById("home-family");
    const heading = document.getElementById("home-family-name");
    const current = document.getElementById("current-vault");
    const choose = document.getElementById("choose-vault");
    context.hidden = !family;
    heading.textContent = family ? "Family · " + family : "";
    if (family) {
      current.setAttribute("aria-labelledby", heading.id);
      choose.setAttribute("aria-describedby", "home-family-privacy");
    } else {
      current.removeAttribute("aria-labelledby");
      choose.removeAttribute("aria-describedby");
    }
  }

  function clear() {
    generation++;
    if (home) labelPersonal(null);
    directory.replaceChildren();
    if (retry) retry.hidden = true;
    status.textContent = "";
  }

  if (!home) dialog.addEventListener("close", () => {
    if (!dialog.open) clear();
  });

  async function load(selectedId, hasPersonal = true, unlocked = document.getElementById("lock")?.hidden === false) {
    clear();
    const request = generation;
    const active = () => request === generation && (home || dialog.open);
    const choose = id => () => {
      if (!active()) return;
      if (!home) dialog.close();
      if (id !== selectedId) switchVault(id);
    };
    const choice = (list, title, detail, id) => {
      const selected = id === selectedId;
      const state = selected && unlocked ? "Unlocked" : "Locked";
      return addChoice(list, title, [selected && "Selected", state, detail].filter(Boolean).join(" · "), selected, choose(id));
    };
    const personal = section("Private", "Only you control your Personal vault.");
    if (!home && hasPersonal) {
      choice(personal.list, "Personal", "", null);
      directory.append(personal.container);
    }
    status.textContent = "Checking your memberships…";
    try {
      const memberships = await api("/v1/vault-directory");
      const { family, businesses, shared } = memberships;
      if (!active()) return;
      if (family && !grouped && (!home || !hasPersonal)) {
        personal.heading.textContent = "Family · " + family;
        if (!hasPersonal) directory.append(personal.heading);
      }
      const groups = document.createDocumentFragment();
      const addShared = (list, vault) => {
        const title = (vault.group || "Shared vault") + " · " + vault.id.slice(-8);
        choice(list, title, vault.role, vault.id);
      };
      // Both presentations use the service's explicit Employee permission. A
      // membership alone, a family name or a sample never implies access.
      const addDestinations = (list, business, company) => {
        let employee;
        if (company && business.employee === true) {
          employee = choice(list, "Employee · " + business.id, "Company owned", "employee:" + business.id);
          employee.classList.add("employee-choice");
        }
        for (const vault of business.vaults) addShared(list, vault);
        return employee;
      };
      if (family && memberships.household?.vaults.length) {
        const household = section("Family sharing · " + family, "The Family owns these logins. Personal stays private.");
        for (const vault of memberships.household.vaults) addShared(household.list, vault);
        groups.append(household.container);
      }
      if (grouped) {
        groups.append(groupedDirectory(memberships, samples, addDestinations, hasPersonal));
      } else {
        for (const business of businesses) {
          const hint = business.vaults.length ? "Shared access follows your group permissions." : "No shared vaults assigned.";
          const group = section("Business · " + business.id, business.employee === true
            ? "The company owns Employee logins. Its authorized Super Admins can recover and transfer them." : hint);
          const employee = addDestinations(group.list, business, true);
          if (employee) {
            // Keep the heading navigable and leave group vaults as separate choices.
            employee.parentElement.remove();
            group.heading.replaceChildren(employee);
            if (!group.list.childElementCount) group.list.remove();
          }
          groups.append(group.container);
        }
      }
      if (shared.length) {
        const other = section("Other shared vaults", "Access is granted separately for each vault.");
        for (const vault of shared) addShared(other.list, vault);
        groups.append(other.container);
      }
      directory.append(groups);
      if (home && hasPersonal && family) labelPersonal(family);
      status.textContent = "";
    } catch (error) {
      if (!active()) return;
      status.textContent = home ? "Could not check memberships." : "Could not check memberships. Close Vaults and reopen it to retry.";
      if (retry) retry.hidden = false;
      onError(error);
    }
  }

  return { load, clear };
}
