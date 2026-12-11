import { lstatSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { ID_PATTERN, UUID_PATTERN } from "../api/http.ts";
import { configuredPath, exact, record, string } from "../config/protected-file.ts";
import { STAGING_DESTINATION, STAGING_OPERATION } from "./profile.ts";

const clientId = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
const vaultOrigin = /^https:\/\/[a-z][a-z\d-]{1,22}[a-z\d]\.vault\.azure\.net$/;
const secretPath = /^\/secrets\/[a-z\d-]{1,127}(?:\/[a-f\d]{32})?$/i;
const secretName = /^[a-z\d-]{1,127}$/i;
const versionId = /^[a-f\d]{32}$/i;

function checked(value: unknown, pattern: RegExp) {
  const text = string(value);
  if (!pattern.test(text)) throw new TypeError("Invalid qualification field");
  return text;
}

function timestamp(value: unknown) {
  const text = string(value);
  const time = Date.parse(text);
  if (!Number.isFinite(time) || new Date(time).toISOString() !== text) {
    throw new TypeError("Expected a UTC timestamp with milliseconds");
  }
  return time;
}

function custodyRead(value: unknown) {
  const row = record(value);
  exact(row, ["at", "callerClientId", "secretId", "succeeded"]);
  const secret = new URL(string(row.secretId));
  if (!vaultOrigin.test(secret.origin) || !secretPath.test(secret.pathname)
      || secret.href !== row.secretId || secret.href !== secret.origin + secret.pathname
      || typeof row.succeeded !== "boolean") {
    throw new TypeError("Invalid projected Key Vault read");
  }
  return {
    at: timestamp(row.at), client: checked(row.callerClientId, clientId).toLowerCase(),
    origin: secret.origin, path: secret.pathname.toLowerCase(), succeeded: row.succeeded,
  };
}

function evidence(value: unknown) {
  const input = record(value);
  const hasOperatingWindow = Object.hasOwn(input, "operatingWindow");
  exact(input, ["tenantId", "requestId", "itemId", "grantId", "holderRef", "vaultOrigin",
    "readerClientId", "windowStart", "windowEnd", "secretGets",
    ...(hasOperatingWindow ? ["operatingWindow"] : [])]);
  let operatingWindow;
  if (hasOperatingWindow) {
    const window = record(input.operatingWindow);
    exact(window, ["start", "end"]);
    const start = timestamp(window.start), end = timestamp(window.end);
    if (start >= end) throw new TypeError("Invalid operating window");
    operatingWindow = { start, end };
  }
  const start = timestamp(input.windowStart);
  const end = timestamp(input.windowEnd);
  if (start >= end || !Array.isArray(input.secretGets)) throw new TypeError("Invalid evidence interval");
  return {
    tenant: checked(input.tenantId, ID_PATTERN), request: checked(input.requestId, UUID_PATTERN).toLowerCase(),
    item: checked(input.itemId, ID_PATTERN), grant: checked(input.grantId, ID_PATTERN),
    holder: checked(input.holderRef, ID_PATTERN), vault: checked(input.vaultOrigin, vaultOrigin),
    reader: checked(input.readerClientId, clientId).toLowerCase(), start, end,
    reads: input.secretGets.map(custodyRead),
    operatingWindow,
  };
}

function missing(reason: string) { return { status: "incomplete", reason } as const; }
function conflict(reason: string) { return { status: "conflict", reason } as const; }

export function reconcilePilotAudit(database: string, input: unknown) {
  const expected = evidence(input);
  const dbPath = configuredPath(database);
  if (!lstatSync(dbPath).isFile()) throw new TypeError("Expected a protected database snapshot");
  const db = new DatabaseSync(dbPath, { readOnly: true });
  try {
    db.exec("PRAGMA query_only=ON; BEGIN");
    const connector = db.prepare("SELECT destination,operation FROM connector_binding WHERE singleton=1").get();
    if (connector?.destination !== STAGING_DESTINATION || connector.operation !== STAGING_OPERATION) {
      return conflict("connector-scope");
    }
    const use = db.prepare(
      "SELECT u.item_id,u.grant_id,u.actor,u.version,u.state,i.name,v.backend_version FROM uses u"
      + " JOIN items i ON i.tenant=u.tenant AND i.id=u.item_id"
      + " JOIN versions v ON v.tenant=u.tenant AND v.item_id=u.item_id AND v.id=u.version"
      + " WHERE u.tenant=? AND u.request_id=?",
    ).get(expected.tenant, expected.request);
    if (!use) return missing("admission-missing");
    if (use.item_id !== expected.item || use.grant_id !== expected.grant || use.actor !== expected.holder) {
      return conflict("admission-scope");
    }
    if (use.state === "admitted") return missing("terminal-missing");
    if (use.state !== "succeeded") return conflict("unexpected-terminal-outcome");
    const events = db.prepare(
      "SELECT seq,item_id,grant_id,actor,version_id,outcome,occurred_at FROM audit"
      + " WHERE tenant=? AND request_id=? AND action='use' AND outcome<>'denied' ORDER BY seq LIMIT 3",
    ).all(expected.tenant, expected.request);
    const [admission, terminal] = events;
    if (events.length !== 2 || admission?.outcome !== "admitted" || terminal?.outcome !== "succeeded"
        || events.some(row => row.item_id !== expected.item || row.grant_id !== expected.grant
          || row.actor !== expected.holder || row.version_id !== use.version)) {
      return conflict("broker-audit-mismatch");
    }
    const admittedAt = timestamp(admission.occurred_at);
    const terminalAt = timestamp(terminal.occurred_at);
    if (expected.start > admittedAt || terminalAt < admittedAt || expected.end < terminalAt) {
      return conflict("broker-audit-window");
    }

    const { operatingWindow } = expected;
    if (operatingWindow) {
      if (admittedAt < operatingWindow.start || admittedAt > operatingWindow.end) {
        return conflict("admission-outside-operating-window");
      }
      const admissions = db.prepare(
        "SELECT seq FROM audit WHERE action='use' AND outcome='admitted' AND occurred_at BETWEEN ? AND ? LIMIT 2",
      ).all(new Date(operatingWindow.start).toISOString(), new Date(operatingWindow.end).toISOString());
      if (admissions.length !== 1 || admissions[0]?.seq !== admission.seq) {
        return conflict("unexpected-operating-window-admissions");
      }
    }

    const objectPath = "/secrets/" + checked(use.name, secretName).toLowerCase();
    const versionPath = objectPath + "/" + checked(use.backend_version, versionId).toLowerCase();
    const relevant = expected.reads.filter(read => read.origin === expected.vault
      && read.at >= expected.start && read.at <= expected.end
      && (read.client === expected.reader || read.path === objectPath || read.path.startsWith(objectPath + "/")));
    if (!relevant.length) return missing("custody-read-missing");
    const [read] = relevant;
    if (relevant.length !== 1 || !read || read.client !== expected.reader || read.path !== versionPath
        || !read.succeeded || read.at < admittedAt || read.at > terminalAt) {
      return conflict("custody-read-mismatch");
    }
    return { status: "reconciled", ...(operatingWindow && { singleAdmission: true }) } as const;
  } finally {
    db.close();
  }
}
