import { unlockKey } from "./crypto.mjs";
import { MigrationFileError, readMigrationFile, prepareImport, prepareExport } from "./migration.mjs";

const byId = id => document.getElementById(id);
const validMarker = value => typeof value === "string" && /^[A-Za-z0-9_-]{43}$/.test(value);
const labels = {
  imported: "Imported.",
  "already-present": "Already imported or an exact copy exists in this vault.",
  capacity: "Vault capacity reached. The record is still in the source file.",
  invalid: "Invalid record. Review its fields in the source file.",
  unsupported: "Unsupported record type. Keep the original in its source.",
  "unsupported-columns": "Contains unsupported CSV fields. Keep the original in its source.",
  passkey: "Passkey. Use the source provider and openWallet for passkey migration.",
  "archived-input": "Archived in the source. Restore it there before importing it.",
  exported: "Included in the download.",
  inactive: "Archived or in trash. Restore the item before exporting it.",
  attachment: "Has an attachment. Download the attachment separately from the item.",
  unreadable: "Could not read the item. Check the item in the vault.",
  retry: "Import unconfirmed. Select the same file to retry.",
};

export function createMigrationControls({ api, run, status, currentVault, currentKey, refresh, download }) {
  const panel = byId("migration");
  const report = byId("migration-report");
  let generation = 0;

  function whileOpen(unlocked) {
    const started = generation;
    return () => started === generation && unlocked() && panel.open;
  }

  function render(outcomes, type) {
    report.replaceChildren(...outcomes.map(outcome => {
      const row = document.createElement("li");
      row.textContent = labels[outcome];
      return row;
    }));
    const written = outcomes.filter(outcome => outcome === type).length;
    byId("migration-result").textContent = written + " of " + outcomes.length + " records " + type + ".";
  }

  function reset() {
    generation++;
    panel.open = false;
    clearForms();
  }

  function clearForms() {
    byId("import-form").reset();
    byId("export-form").reset();
    byId("migration-result").textContent = "";
    report.replaceChildren();
  }

  panel.addEventListener("toggle", () => {
    if (panel.open) return;
    generation++;
    clearForms();
  });

  async function commitImport(path, snapshot, planned, retry, active) {
    if (!planned.items.length) return "done";
    try {
      await api(path, { method: "POST", payload: { marker: snapshot.marker, items: planned.items } });
      return "done";
    } catch (error) {
      if (!active() || [401, 423].includes(error.statusCode)) throw error;
      if (retry && error.statusCode === 409) return "retry";
      render(planned.outcomes.map(outcome => outcome === "imported" ? "retry" : outcome), "imported");
      status("Could not confirm the import. Select the same file to retry.");
      return "unconfirmed";
    }
  }

  async function applyImport(vault, key, source, active) {
    const path = "/v1/vault/" + vault.id + "/migration";
    for (let attempt = 0; attempt < 2; attempt++) {
      const snapshot = await api(path);
      if (!active()) return;
      const planned = await prepareImport(key, vault.id, snapshot, source, active);
      if (!active()) return;
      const result = await commitImport(path, snapshot, planned, attempt === 0, active);
      if (result === "retry") continue;
      if (result === "done" && active()) {
        render(planned.outcomes, "imported");
        await refresh(active);
      }
      return;
    }
  }

  byId("import-form").onsubmit = run(async unlocked => {
    const vault = currentVault();
    const key = currentKey();
    const active = whileOpen(unlocked);
    const file = byId("import-file").files[0];
    clearForms();
    if (!vault || !key || !file || !active()) return;
    let source;
    try {
      source = await readMigrationFile(file);
    } catch (error) {
      if (!(error instanceof MigrationFileError)) throw error;
      if (active()) status(error.message);
      return;
    }
    if (active()) await applyImport(vault, key, source, active);
  }, "Could not complete the import. Select the same file to retry.");

  async function confirmExport(path, current, marker, active) {
    const verified = await api("/v1/vault");
    if (!active()) return false;
    if (verified?.id !== current.id || verified.key.salt !== current.key.salt ||
        verified.key.wrapped.data !== current.key.wrapped.data || verified.key.wrapped.iv !== current.key.wrapped.iv) {
      status("The vault key changed. Enter the current passphrase and try again.");
      return false;
    }
    // An edit or archive in another tab leaves the key wrap unchanged.
    const latest = await api(path + "/marker");
    if (!active()) return false;
    if (!validMarker(latest?.marker)) throw new Error("Invalid export marker");
    if (latest.marker === marker) return true;
    status("Vault contents changed. Review your items and try the export again.");
    return false;
  }

  byId("export-form").onsubmit = run(async unlocked => {
    const vault = currentVault();
    const passphrase = byId("export-passphrase").value;
    const active = whileOpen(unlocked);
    clearForms();
    if (!vault || !currentKey() || !passphrase || !active()) return;
    const current = await api("/v1/vault");
    if (!active() || current?.id !== vault.id) return;
    let key;
    try {
      key = await unlockKey(current.id, current.key, passphrase);
    } catch {
      if (active()) {
        status("Could not verify the vault passphrase.");
        byId("export-passphrase").focus();
      }
      return;
    }
    if (!active()) return;
    const path = "/v1/vault/" + vault.id + "/migration";
    const { rows, marker } = await api(path + "/export");
    if (!active()) return;
    if (!validMarker(marker)) throw new Error("Invalid export marker");
    const result = await prepareExport(key, vault.id, rows, active);
    if (!active() || !await confirmExport(path, current, marker, active)) return;
    if (result.file.items.length) {
      download(JSON.stringify(result.file, null, 2), "application/json", "openpass-personal-vault.json");
    }
    render(result.outcomes, "exported");
  }, "Could not prepare the export. Check your connection and try again.");

  return { reset };
}
