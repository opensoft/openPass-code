import { sealItemLink } from "./crypto.mjs";

const byId = id => document.getElementById(id);
const pathFor = item => "/v1/item-links/owned/" + item.id;

export function createItemLinkControls({ api, run, status, current, readSecret }) {
  const panel = byId("item-links");
  const form = byId("item-link-form");
  const result = byId("new-item-link");
  const history = byId("item-link-history");

  function clearLink() {
    result.hidden = true;
    byId("new-item-link-url").value = "";
  }

  function reset() {
    panel.open = false;
    panel.hidden = true;
    form.reset();
    history.replaceChildren();
    clearLink();
  }

  function show(entry) {
    panel.hidden = Boolean(entry.summary && entry.summary.type !== "login");
    form.hidden = entry.summary?.type !== "login" || Boolean(entry.archived);
  }

  async function refresh(entry, active) {
    const links = await api(pathFor(entry));
    if (!active() || !panel.open || current() !== entry) return;
    history.replaceChildren(...links.map(link => {
      const row = document.createElement("li");
      const detail = document.createElement("p");
      detail.textContent = link.recipient + " · " + link.status + " · revision " + link.version +
        " · expires " + new Date(link.expiresAt).toLocaleString() + " · deliveries " + link.openCount;
      row.append(detail);
      if (link.lastOpenedAt !== null) {
        const last = document.createElement("p");
        last.textContent = "Last delivery " + new Date(link.lastOpenedAt).toLocaleString();
        row.append(last);
      }
      if (link.status === "active") {
        const revoke = document.createElement("button");
        revoke.type = "button";
        revoke.textContent = "Revoke link for " + link.recipient + " (" + link.id.slice(-8) + ")";
        revoke.onclick = run(async currentRequest => {
          if (current() !== entry || !confirm("Revoke future access to this link?")) return;
          await api(pathFor(entry) + "/" + link.id, { method: "DELETE" });
          if (!currentRequest() || current() !== entry) return;
          clearLink();
          status("Item link revoked.");
          await refresh(entry, currentRequest);
        }, "Could not revoke this item link.");
        row.append(revoke);
      }
      return row;
    }));
    if (links.length === 0) {
      const empty = document.createElement("li");
      empty.textContent = "No links for this item.";
      history.append(empty);
    }
  }

  const load = run(async active => {
    const entry = current();
    if (entry && panel.open) await refresh(entry, active);
  }, "Could not load item link history.");

  panel.ontoggle = () => {
    if (panel.open) void load();
    else clearLink();
  };
  byId("refresh-item-links").onclick = load;

  form.onsubmit = run(async active => {
    const entry = current();
    if (entry?.summary?.type !== "login" || entry.archived || !panel.open) return;
    clearLink();
    const recipient = byId("item-link-recipient").value.trim();
    if (!recipient) return status("Enter the recipient's configured account subject.");
    const durationSeconds = Number(byId("item-link-duration").value);
    const { password } = await readSecret(entry);
    if (!active() || current() !== entry || !panel.open) return;
    const { title, username, website } = entry.summary;
    const id = crypto.randomUUID();
    const { code, sealed } = await sealItemLink(id, { title, username, website, password });
    if (!active() || current() !== entry || !panel.open) return;
    await api(pathFor(entry), { method: "POST", payload: { id, expectedVersion: entry.version, recipient, durationSeconds, sealed } });
    if (!active() || current() !== entry || !panel.open) return;
    form.reset();
    const field = byId("new-item-link-url");
    field.value = location.origin + "/share/#" + id + "." + code;
    result.hidden = false;
    field.focus();
    field.select();
    status("Item link created.");
    await refresh(entry, active);
  }, "Could not create the item link. Check the recipient and item revision.");

  return { reset, show };
}
