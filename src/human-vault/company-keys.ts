import { createDecipheriv, createHash, createPrivateKey, createPublicKey, privateDecrypt } from "node:crypto";
import { Problem } from "../api/problems.ts";
import { configuredPath, exact, readBounded, record, string } from "../config/protected-file.ts";
import { isOrganizationId } from "./organizations.ts";
import { checkIncidentRecord } from "./web/incident-response.mjs";
import { checkEmployeeCoverage } from "./web/employee-breach-coverage.mjs";
import { checkEmployeeNoticeChoice } from "./web/employee-notice-choice.mjs";
import { checkEmployeeDeliveryLedger } from "./web/employee-notice-delivery.mjs";

export interface Company {
  tenant: string;
  id: string;
  superAdmins: string[];
  keys: { id: string; path: string }[];
}

// No recovery secret is part of the account mapping or the SQLite store.
export function companyVaults(raw: unknown): Company[] {
  if (raw === undefined) return [];
  if (!Array.isArray(raw) || raw.length > 128) throw new TypeError("Invalid company policies");
  const scopes = new Set<string>();
  const fingerprints = new Set<string>();
  return raw.map(value => {
    const policy = record(value);
    exact(policy, ["tenant", "id", "superAdmins", "keys"]);
    const tenant = string(policy.tenant);
    const { id, superAdmins, keys } = policy;
    const scope = JSON.stringify([tenant, id]);
    if (!isOrganizationId(id) || scopes.has(scope) || !Array.isArray(superAdmins) || !superAdmins.length ||
        superAdmins.length > 128 || new Set(superAdmins).size !== superAdmins.length ||
        !Array.isArray(keys) || !keys.length || keys.length > 16) throw new TypeError("Invalid company");
    scopes.add(scope);
    return { tenant, id, superAdmins: superAdmins.map(string), keys: keys.map(entry => {
      const key = record(entry);
      exact(key, ["id", "path"]);
      const fingerprint = string(key.id);
      if (!/^[A-Za-z0-9_-]{43}$/.test(fingerprint) || fingerprints.has(fingerprint)) {
        throw new TypeError("Expected distinct company key fingerprints");
      }
      fingerprints.add(fingerprint);
      return { id: fingerprint, path: configuredPath(key.path) };
    }) };
  });
}

function custodyKey(company: Company, kid: string) {
  const reference = company.keys.find(key => key.id === kid);
  if (!reference) throw new Problem(503);
  const pem = readBounded(reference.path);
  try {
    const key = createPrivateKey(pem);
    const spki = createPublicKey(key).export({ format: "der", type: "spki" });
    if (key.asymmetricKeyType !== "rsa" || (key.asymmetricKeyDetails?.modulusLength ?? 0) < 2048 ||
        createHash("sha256").update(spki).digest("base64url") !== kid) throw new Problem(503);
    return { key, spki };
  } finally {
    pem.fill(0);
  }
}

export function recoveryDescriptor(company: Company, scope: string) {
  const kid = company.keys[0]!.id;
  const { spki } = custodyKey(company, kid);
  return { scope, kid, spki: spki.toString("base64url") };
}

export function requireRetainedKeys(company: Company, retained: string[]) {
  for (const kid of retained) custodyKey(company, kid);
}

function bytes(value: unknown, max: number) {
  if (typeof value !== "string" || !value.length || value.length > max) throw new Problem(400);
  const decoded = Buffer.from(value, "base64url");
  if (decoded.toString("base64url") !== value) throw new Problem(400);
  return decoded;
}

const envelopeFields = ["data", "iv", "kid", "wrapped"];

export function envelope(value: unknown) {
  if (!value || typeof value !== "object" || Array.isArray(value) ||
      Object.keys(value).length !== envelopeFields.length ||
      envelopeFields.some(field => !Object.hasOwn(value, field))) throw new Problem(400);
  const { data, iv, kid, wrapped } = value as Record<string, unknown>;
  if (typeof kid !== "string" || typeof data !== "string" || typeof iv !== "string" || typeof wrapped !== "string" ||
      kid.length !== 43 || iv.length !== 16 || data.length > 2_000_000 || wrapped.length > 2048) throw new Problem(400);
  return { data, iv, kid, wrapped };
}

function checkLogin(clear: Buffer) {
  const login = record(JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(clear)));
  exact(login, ["title", "username", "password", "website", "attachment"]);
  if (typeof login.title !== "string" || !login.title.trim() || login.title.length > 180 ||
      typeof login.username !== "string" || login.username.length > 512 ||
      typeof login.password !== "string" || !login.password || login.password.length > 4096 ||
      typeof login.website !== "string" || login.website.length > 2048) throw new Problem(400);
  if (login.attachment !== null) {
    const file = record(login.attachment);
    exact(file, ["name", "data"]);
    const payload = typeof file.data === "string" ? Buffer.from(file.data, "base64") : undefined;
    if (!payload || payload.length > 1_048_576 || payload.toString("base64") !== file.data ||
        typeof file.name !== "string" || !file.name.length || file.name.length > 255) throw new Problem(400);
  }
  const url = URL.canParse(login.website) ? new URL(login.website) : null;
  const website = url?.protocol === "https:" && !url.username && !url.password ? url.origin : "";
  return { title: login.title, username: login.username, website };
}

// Verify the envelope inside the trusted custody boundary before admitting a
// revision. Do not hand plaintext to the store, inventory, audit or transfer.
function verifiedLogin<T>(company: Company, scope: string, item: string, revision: number,
  sealed: ReturnType<typeof envelope>, select: (metadata: ReturnType<typeof checkLogin>, key: Buffer) => T) {
  const { key } = custodyKey(company, sealed.kid);
  const binding = Buffer.from(JSON.stringify(["openpass-employee-v1", scope, item, revision, sealed.kid]));
  let dataKey: Buffer | undefined;
  let clear: Buffer | undefined;
  try {
    dataKey = privateDecrypt({ key, oaepHash: "sha256", oaepLabel: binding }, bytes(sealed.wrapped, 2048));
    const data = bytes(sealed.data, 2_000_000);
    const cipher = createDecipheriv("aes-256-gcm", dataKey, bytes(sealed.iv, 16), { authTagLength: 16 });
    cipher.setAAD(binding);
    cipher.setAuthTag(data.subarray(-16));
    clear = cipher.update(data.subarray(0, -16));
    cipher.final();
    return select(checkLogin(clear), dataKey);
  } catch {
    throw new Problem(400);
  } finally {
    clear?.fill(0);
    dataKey?.fill(0);
  }
}

export function releaseKey(company: Company, scope: string, item: string, revision: number,
  sealed: ReturnType<typeof envelope>) {
  return verifiedLogin(company, scope, item, revision, sealed, (_, key) => key.toString("base64url"));
}

// Browsing a work vault must not release credentials, attachments or item
// keys to the browser. Return just the permitted fields for a current row.
export function loginSummary(company: Company, scope: string, item: string, revision: number,
  sealed: ReturnType<typeof envelope>) {
  return verifiedLogin(company, scope, item, revision, sealed, metadata => metadata);
}

export function employeeIncidentVault(scope: string, item: string) {
  return JSON.stringify(["employee", scope, item]);
}

// A company incident has its own data key. The authenticated address includes
// the company, affected item, case and version; it cannot be replayed as a
// login, another case or another company's history.
export function releaseIncidentKey(company: Company, scope: string, item: string, id: string,
  version: number, sealed: ReturnType<typeof envelope>, expectedItemRevision?: number) {
  const { key } = custodyKey(company, sealed.kid);
  const binding = Buffer.from(JSON.stringify(["openpass-employee-incident-v1", scope, item, id, version, sealed.kid]));
  let dataKey: Buffer | undefined;
  let clear: Buffer | undefined;
  try {
    dataKey = privateDecrypt({ key, oaepHash: "sha256", oaepLabel: binding }, bytes(sealed.wrapped, 2048));
    const data = bytes(sealed.data, 33_000);
    if (data.length < 16 || data.length > 24 * 1024 + 16) throw new Problem(400);
    const cipher = createDecipheriv("aes-256-gcm", dataKey, bytes(sealed.iv, 16), { authTagLength: 16 });
    cipher.setAAD(binding);
    cipher.setAuthTag(data.subarray(-16));
    clear = cipher.update(data.subarray(0, -16));
    cipher.final();
    const payload = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(clear)) as Record<string, unknown>;
    if (payload.format !== 1 || Object.keys(payload).length !== 2) throw new Problem(400);
    const record = checkIncidentRecord(payload.record, employeeIncidentVault(scope, item));
    const matches = record.matches as Array<{ itemId?: string; itemVersion?: number }>;
    const steps = [...record.actions as Array<{ itemId?: string }>, ...record.history as Array<{ itemId?: string }>];
    if (matches.some(match => match.itemId !== item ||
        expectedItemRevision !== undefined && match.itemVersion !== expectedItemRevision) ||
        steps.some(step => step.itemId && step.itemId !== item)) {
      throw new Problem(400);
    }
    return dataKey.toString("base64url");
  } catch {
    throw new Problem(400);
  } finally {
    clear?.fill(0);
    dataKey?.fill(0);
  }
}

// A per-principal company audit receipt is never treated as a login or an
// incident. Its inventory digest is part of the authenticated address, so a
// receipt cannot be replayed after the person's effective work scope changes.
function releaseCompanyRecordKey(company: Company, sealed: ReturnType<typeof envelope>,
  address: unknown[], maximum: number, check: (value: unknown) => unknown) {
  const { key } = custodyKey(company, sealed.kid);
  const binding = Buffer.from(JSON.stringify(address));
  let dataKey: Buffer | undefined;
  let clear: Buffer | undefined;
  try {
    dataKey = privateDecrypt({ key, oaepHash: "sha256", oaepLabel: binding }, bytes(sealed.wrapped, 2048));
    const data = bytes(sealed.data, 600_000);
    if (data.length < 16 || data.length > maximum + 16) throw new Problem(400);
    const cipher = createDecipheriv("aes-256-gcm", dataKey, bytes(sealed.iv, 16), { authTagLength: 16 });
    cipher.setAAD(binding);
    cipher.setAuthTag(data.subarray(-16));
    clear = cipher.update(data.subarray(0, -16));
    cipher.final();
    check(JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(clear)));
    return dataKey.toString("base64url");
  } catch {
    throw new Problem(400);
  } finally {
    clear?.fill(0);
    dataKey?.fill(0);
  }
}

export function releaseEmployeeCoverageKey(company: Company, scope: string, principal: string,
  version: number, digest: string, sealed: ReturnType<typeof envelope>) {
  return releaseCompanyRecordKey(company, sealed,
    ["openpass-employee-coverage-v1", scope, principal, version, digest, sealed.kid],
    400_000, checkEmployeeCoverage);
}

export function releaseEmployeeNoticeChoiceKey(company: Company, scope: string, principal: string,
  version: number, sealed: ReturnType<typeof envelope>) {
  return releaseCompanyRecordKey(company, sealed,
    ["openpass-employee-notice-choice-v1", scope, principal, version, sealed.kid],
    1024, checkEmployeeNoticeChoice);
}

export function releaseEmployeeNoticeDeliveryKey(company: Company, scope: string, principal: string,
  version: number, sealed: ReturnType<typeof envelope>) {
  return releaseCompanyRecordKey(company, sealed,
    ["openpass-employee-notice-delivery-v1", scope, principal, version, sealed.kid],
    32 * 1024, checkEmployeeDeliveryLedger);
}
