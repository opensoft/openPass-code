import { bytes, encoded } from "./crypto.mjs";
import { checkIncidentRecord } from "./incident-response.mjs";
import { checkEmployeeCoverage } from "./employee-breach-coverage.mjs";
import { checkEmployeeNoticeChoice } from "./employee-notice-choice.mjs";
import { checkEmployeeDeliveryLedger } from "./employee-notice-delivery.mjs";

const text = new TextEncoder();
const binding = (scope, item, revision, kid) =>
  text.encode(JSON.stringify(["openpass-employee-v1", scope, item, revision, kid]));

export async function sealWork({ scope, kid, spki }, item, revision, value) {
  const recovery = await crypto.subtle.importKey("spki", bytes(spki),
    { name: "RSA-OAEP", hash: "SHA-256" }, false, ["wrapKey"]);
  const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt"]);
  const additionalData = binding(scope, item, revision, kid);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const wrapped = await crypto.subtle.wrapKey("raw", key, recovery, { name: "RSA-OAEP", label: additionalData });
  const data = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData }, key, text.encode(JSON.stringify(value)));
  return { kid, wrapped: encoded(wrapped), iv: encoded(iv), data: encoded(data) };
}

export async function openWork(scope, item, revision, sealed, material) {
  const key = await crypto.subtle.importKey("raw", bytes(material), "AES-GCM", false, ["decrypt"]);
  const additionalData = binding(scope, item, revision, sealed.kid);
  const raw = await crypto.subtle.decrypt({ name: "AES-GCM", iv: bytes(sealed.iv), additionalData }, key, bytes(sealed.data));
  return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(raw));
}

export const employeeIncidentVault = (scope, item) => JSON.stringify(["employee", scope, item]);
const incidentBinding = (scope, item, id, version, kid) =>
  text.encode(JSON.stringify(["openpass-employee-incident-v1", scope, item, id, version, kid]));

export async function sealWorkIncident(descriptor, item, id, version, record) {
  const { scope, kid, spki } = descriptor;
  checkIncidentRecord(record, employeeIncidentVault(scope, item));
  if (record.matches.some(match => match.itemId !== item) ||
      [...record.actions, ...record.history].some(step => step.itemId && step.itemId !== item)) {
    throw new TypeError("Incident belongs to another Employee item");
  }
  const clear = text.encode(JSON.stringify({ format: 1, record }));
  if (clear.length > 24 * 1024) throw new TypeError("Incident exceeds 24 KiB");
  const recovery = await crypto.subtle.importKey("spki", bytes(spki),
    { name: "RSA-OAEP", hash: "SHA-256" }, false, ["wrapKey"]);
  const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt"]);
  const additionalData = incidentBinding(scope, item, id, version, kid);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const wrapped = await crypto.subtle.wrapKey("raw", key, recovery, { name: "RSA-OAEP", label: additionalData });
  const data = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData }, key, clear);
  return { kid, wrapped: encoded(wrapped), iv: encoded(iv), data: encoded(data) };
}

export async function openWorkIncident(scope, item, id, version, sealed, material) {
  const key = await crypto.subtle.importKey("raw", bytes(material), "AES-GCM", false, ["decrypt"]);
  const additionalData = incidentBinding(scope, item, id, version, sealed.kid);
  const raw = await crypto.subtle.decrypt({ name: "AES-GCM", iv: bytes(sealed.iv), additionalData }, key, bytes(sealed.data));
  const payload = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(raw));
  if (payload?.format !== 1) throw new TypeError("Unknown incident history format");
  return checkIncidentRecord(payload.record, employeeIncidentVault(scope, item));
}

const coverageBinding = (scope, principal, version, digest, kid) =>
  text.encode(JSON.stringify(["openpass-employee-coverage-v1", scope, principal, version, digest, kid]));

async function sealEmployeeRecord({ kid, spki }, additionalData, clear) {
  const recovery = await crypto.subtle.importKey("spki", bytes(spki),
    { name: "RSA-OAEP", hash: "SHA-256" }, false, ["wrapKey"]);
  const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const wrapped = await crypto.subtle.wrapKey("raw", key, recovery, { name: "RSA-OAEP", label: additionalData });
  const data = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData }, key, clear);
  return { kid, wrapped: encoded(wrapped), iv: encoded(iv), data: encoded(data) };
}

async function openEmployeeRecord(sealed, material, additionalData) {
  const key = await crypto.subtle.importKey("raw", bytes(material), "AES-GCM", false, ["decrypt"]);
  const raw = await crypto.subtle.decrypt({ name: "AES-GCM", iv: bytes(sealed.iv),
    additionalData }, key, bytes(sealed.data));
  return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(raw));
}

export async function sealEmployeeCoverage({ scope, principal, kid, spki }, version, digest, coverage) {
  checkEmployeeCoverage(coverage);
  if (typeof principal !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(principal) ||
      typeof digest !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(digest)) {
    throw new TypeError("Invalid Employee coverage scope");
  }
  const clear = text.encode(JSON.stringify(coverage));
  if (clear.length > 400_000) throw new TypeError("Employee coverage exceeds 400 kB");
  return sealEmployeeRecord({ kid, spki }, coverageBinding(scope, principal, version, digest, kid), clear);
}

export async function openEmployeeCoverage(scope, principal, version, digest, sealed, material) {
  return checkEmployeeCoverage(await openEmployeeRecord(sealed, material,
    coverageBinding(scope, principal, version, digest, sealed.kid)));
}

const noticeChoiceBinding = (scope, principal, version, kid) =>
  text.encode(JSON.stringify(["openpass-employee-notice-choice-v1", scope, principal, version, kid]));

// Consent belongs to one person in one company and survives a change in the
// person's item inventory. Its ciphertext never contains incident details.
export async function sealEmployeeNoticeChoice({ scope, principal, kid, spki }, version, choice) {
  checkEmployeeNoticeChoice(choice);
  if (typeof principal !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(principal) ||
      !Number.isSafeInteger(version) || version < 1 || version > 1_000_000) {
    throw new TypeError("Invalid Employee notice choice address");
  }
  const clear = text.encode(JSON.stringify(choice));
  if (clear.length > 1024) throw new TypeError("Employee notice choice exceeds 1 KiB");
  return sealEmployeeRecord({ kid, spki }, noticeChoiceBinding(scope, principal, version, kid), clear);
}

export async function openEmployeeNoticeChoice(scope, principal, version, sealed, material) {
  return checkEmployeeNoticeChoice(await openEmployeeRecord(sealed, material,
    noticeChoiceBinding(scope, principal, version, sealed.kid)));
}

const noticeDeliveryBinding = (scope, principal, version, kid) =>
  text.encode(JSON.stringify(["openpass-employee-notice-delivery-v1", scope, principal, version, kid]));

export async function sealEmployeeNoticeDelivery({ scope, principal, kid, spki }, version, ledger) {
  checkEmployeeDeliveryLedger(ledger);
  if (typeof principal !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(principal) ||
      !Number.isSafeInteger(version) || version < 1 || version > 1_000_000) {
    throw new TypeError("Invalid Employee notice delivery address");
  }
  const clear = text.encode(JSON.stringify(ledger));
  if (clear.length > 32 * 1024) throw new TypeError("Employee notice delivery exceeds 32 KiB");
  return sealEmployeeRecord({ kid, spki },
    noticeDeliveryBinding(scope, principal, version, kid), clear);
}

export async function openEmployeeNoticeDelivery(scope, principal, version, sealed, material) {
  return checkEmployeeDeliveryLedger(await openEmployeeRecord(sealed, material,
    noticeDeliveryBinding(scope, principal, version, sealed.kid)));
}
