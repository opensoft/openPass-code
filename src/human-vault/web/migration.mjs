import { openItemSecret, openItemSummary, openMigrationReceipt, sealItem, sealMigrationReceipt,
  validateItemRecord } from "./crypto.mjs";
import { itemTypes } from "./item-types.mjs";
import { tagsFromInput } from "./organization.mjs";

export const portableFormat = "openpass-vault-migration";
export const migrationFileLimit = 4 * 1024 * 1024;
const maxRows = 1000;
const maxColumns = 64;
const knownSchema = type => typeof type === "string" && Object.hasOwn(itemTypes, type) && type !== "document";
const otpLinkNames = new Set(["linkedLoginId", "linkedAccount", "linkedOrigin"]);

const fieldsByHeader = new Map([
  ["title", "title"], ["name", "title"], ["website", "website"], ["url", "website"],
  ["username", "username"], ["password", "password"], ["favorite", "favorite"], ["favorite status", "favorite"],
  ["archived", "archived"], ["archived status", "archived"], ["tags", "tags"],
]);

export class MigrationFileError extends Error {}

function readQuotedField(source, start) {
  let cursor = start + 1;
  let value = "";
  for (;;) {
    const quote = source.indexOf('"', cursor);
    if (quote < 0) throw new MigrationFileError("The CSV contains an unclosed quoted field.");
    value += source.slice(cursor, quote);
    if (source[quote + 1] !== '"') return { value, end: quote + 1 };
    value += '"';
    cursor = quote + 2;
  }
}

function readCsvField(source, start, delimiter) {
  if (source[start] === '"') return readQuotedField(source, start);
  delimiter.lastIndex = start;
  const end = delimiter.exec(source)?.index ?? source.length;
  const value = source.slice(start, end);
  if (value.includes('"')) throw new MigrationFileError("The CSV contains invalid quoting. Check the file and try again.");
  return { value, end };
}

function readCsvRecord(source, start, delimiter) {
  const row = [];
  let index = start;
  let separator;
  do {
    const { value, end } = readCsvField(source, index, delimiter);
    separator = source[end];
    if (separator !== undefined && ![",", "\r", "\n"].includes(separator)) {
      throw new MigrationFileError("The CSV contains invalid quoting. Check the file and try again.");
    }
    row.push(value);
    if (row.length > maxColumns) throw new MigrationFileError("Use a CSV with at most 64 columns.");
    index = end + 1;
  } while (separator === ",");
  if (separator === "\r" && source[index] === "\n") index++;
  return { row, end: index };
}

function csvRows(source) {
  const rows = [];
  const delimiter = /[,\r\n]/g;
  let start = 0;
  while (start < source.length) {
    const { row, end } = readCsvRecord(source, start, delimiter);
    rows.push(row);
    if (rows.length > maxRows + 1) throw new MigrationFileError("Split the file into at most 1,000 records per import.");
    start = end;
  }
  return rows;
}

function portableRecord(record) {
  if (!record || typeof record !== "object" || Array.isArray(record) ||
      Object.keys(record).length !== 2 || !record.summary || !record.secret) return { outcome: "invalid" };
  if (!knownSchema(record.summary.type)) {
    return { outcome: /passkey/i.test(String(record.summary.type)) ? "passkey" : "unsupported" };
  }
  try {
    validateItemRecord(record);
  } catch {
    return { outcome: "invalid" };
  }
  const { type, title, tags, favorite } = record.summary;
  const summary = { type, title };
  for (const { name, optional } of itemTypes[type].visible) {
    const value = record.summary[name];
    if (!optional || value) summary[name] = value;
  }
  if (tags?.length) summary.tags = tags;
  if (favorite) summary.favorite = true;
  const secret = Object.fromEntries(itemTypes[type].protected
    // Portable import assigns new item IDs. Its code-to-login link must be
    // selected again in the destination vault, never carried across by ID.
    .filter(({ name }) => !otpLinkNames.has(name) && Object.hasOwn(record.secret, name))
    .map(({ name }) => [name, record.secret[name]]));
  return { record: { summary, secret } };
}

function jsonRecords(source) {
  let data;
  try {
    data = JSON.parse(source);
  } catch {
    throw new MigrationFileError("Choose a valid openPass migration JSON file.");
  }
  if (data?.format !== portableFormat || data.version !== 1 ||
      Object.keys(data).length !== 3 || !Array.isArray(data.items)) {
    throw new MigrationFileError("Choose an openPass version 1 migration JSON file.");
  }
  if (data.items.length > maxRows) throw new MigrationFileError("Split the file into at most 1,000 records per import.");
  return data.items.map(portableRecord);
}

function csvFlag(value) {
  const flag = value?.trim().toLowerCase();
  if (!flag || ["0", "false", "no"].includes(flag)) return false;
  if (["1", "true", "yes"].includes(flag)) return true;
  throw new TypeError("Invalid CSV flag");
}

function csvRecords(source) {
  const [header, ...rows] = csvRows(source);
  const headings = header?.map(label => label.trim().toLowerCase()) ?? [];
  const columns = headings.map(label => fieldsByHeader.get(label));
  const known = columns.filter(Boolean);
  if (!["website", "username", "password"].every(key => known.includes(key)) || new Set(known).size !== known.length) {
    throw new MigrationFileError("Use a CSV with unique Website or URL, Username, and Password columns.");
  }
  return rows.map(row => {
    if (row.length !== columns.length) return { outcome: "invalid" };
    if (row.some((field, index) => field !== "" && /passkey/.test(headings[index]))) return { outcome: "passkey" };
    if (row.some((field, index) => !columns[index] && field !== "")) return { outcome: "unsupported-columns" };
    const fields = {};
    for (const [index, key] of columns.entries()) {
      if (key) fields[key] = row[index];
    }
    try {
      if (csvFlag(fields.archived)) return { outcome: "archived-input" };
      const tags = fields.tags ? tagsFromInput(fields.tags) : [];
      return portableRecord({
        summary: { type: "login", title: fields.title?.trim() || "Imported login",
          username: fields.username, website: fields.website, favorite: csvFlag(fields.favorite), tags },
        secret: { password: fields.password },
      });
    } catch {
      return { outcome: "invalid" };
    }
  });
}

export async function readMigrationFile(file) {
  if (file.size > migrationFileLimit) throw new MigrationFileError("Choose a file up to 4 MiB.");
  let source;
  try {
    source = new TextDecoder("utf-8", { fatal: true }).decode(await file.arrayBuffer());
  } catch {
    throw new MigrationFileError("Choose a UTF-8 migration file.");
  }
  if (/\.csv$/i.test(file.name)) return csvRecords(source);
  if (/\.json$/i.test(file.name)) return jsonRecords(source);
  throw new MigrationFileError("Choose a password CSV or openPass migration JSON file.");
}

async function fingerprint({ summary, secret }) {
  const tags = summary.tags?.slice().sort((left, right) => left < right ? -1 : left > right ? 1 : 0);
  const canonical = tags ? { ...summary, tags } : summary;
  const bytes = new TextEncoder().encode(JSON.stringify([canonical, secret]));
  try {
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
    return Array.from(digest, byte => byte.toString(16).padStart(2, "0")).join("");
  } finally {
    bytes.fill(0);
  }
}

async function readPortable(key, vault, row) {
  if (!row.envelope || row.archived) return { outcome: "inactive" };
  if (row.hasAttachment) return { outcome: "attachment" };
  const summary = await openItemSummary(key, vault, row.id, row);
  if (!knownSchema(summary.type)) return { outcome: "unsupported" };
  const secret = await openItemSecret(key, vault, row.id, row, summary.type);
  return portableRecord({ summary, secret });
}

async function knownFingerprints(key, vault, snapshot, active) {
  const known = new Set();
  for (const receipt of snapshot.receipts) {
    if (!active()) return;
    known.add(await openMigrationReceipt(key, vault, receipt));
  }
  for (const row of snapshot.rows) {
    if (!active()) return;
    const { record } = await readPortable(key, vault, { ...row, archived: false });
    if (record) known.add(await fingerprint(record));
  }
  return known;
}

export async function prepareImport(key, vault, snapshot, source, active) {
  const known = await knownFingerprints(key, vault, snapshot, active);
  const items = [];
  const outcomes = [];
  for (const row of source) {
    if (!active()) return;
    if (!row.record) {
      outcomes.push(row.outcome);
      continue;
    }
    const digest = await fingerprint(row.record);
    if (known.has(digest)) {
      outcomes.push("already-present");
    } else if (items.length >= snapshot.capacity) {
      outcomes.push("capacity");
    } else {
      const id = crypto.randomUUID();
      const envelope = await sealItem(key, vault, id, 1, row.record);
      const receipt = await sealMigrationReceipt(key, vault, id, digest);
      if (!active()) return;
      known.add(digest);
      items.push({ id, envelope, receipt });
      outcomes.push("imported");
    }
  }
  if (active()) return { items, outcomes };
}

export async function prepareExport(key, vault, rows, active) {
  const items = [];
  const outcomes = [];
  for (const row of rows) {
    if (!active()) return;
    try {
      const { outcome, record } = await readPortable(key, vault, row);
      if (record) items.push(record);
      outcomes.push(record ? "exported" : outcome);
    } catch {
      outcomes.push("unreadable");
    }
  }
  if (active()) return { file: { format: portableFormat, version: 1, items }, outcomes };
}
