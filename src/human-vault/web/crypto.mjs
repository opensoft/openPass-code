import { itemTypes } from "./item-types.mjs";
import { validateTotpSetup } from "./totp.mjs";
import { checkCollections, checkOrganization } from "./organization.mjs";

const text = new TextEncoder();
const decode = new TextDecoder("utf-8", { fatal: true });

export function bytes(value) {
  return Uint8Array.from(atob(value.replaceAll("-", "+").replaceAll("_", "/")), character => character.codePointAt(0));
}

export function encoded(value) {
  const data = new Uint8Array(value);
  const chunk = 16 * 1024;
  let binary = "";
  for (let offset = 0; offset < data.length; offset += chunk) {
    binary += String.fromCharCode(...data.subarray(offset, offset + chunk));
  }
  return btoa(binary).split("=", 1)[0]
    .replaceAll("+", "-").replaceAll("/", "_");
}

function associatedData(...fields) {
  return text.encode(JSON.stringify(["openpass-human-vault-v1", ...fields]));
}

async function derive(passphrase, salt, usage) {
  const material = text.encode(passphrase);
  try {
    const base = await crypto.subtle.importKey("raw", material, "PBKDF2", false, ["deriveKey"]);
    return await crypto.subtle.deriveKey(
      { name: "PBKDF2", hash: "SHA-256", salt, iterations: 600_000 },
      base, { name: "AES-GCM", length: 256 }, false, [usage],
    );
  } finally {
    material.fill(0);
  }
}

function cipher(iv, bind) {
  return { name: "AES-GCM", iv, additionalData: bind };
}

async function wrapVaultKey(id, passphrase, material) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const wrapKey = await derive(passphrase, salt, "encrypt");
  const wrapped = await crypto.subtle.encrypt(cipher(iv, associatedData(id, "key")), wrapKey, material);
  return { salt: encoded(salt), wrapped: { iv: encoded(iv), data: encoded(wrapped) } };
}

export function importVaultKey(material) {
  return crypto.subtle.importKey("raw", material, "AES-GCM", false, ["encrypt", "decrypt"]);
}

export async function createKey(id, passphrase, prepare) {
  const material = crypto.getRandomValues(new Uint8Array(32));
  try {
    const wrapped = await wrapVaultKey(id, passphrase, material);
    const key = await importVaultKey(material);
    if (prepare) await prepare(key, material, id);
    return { key, ...wrapped };
  } finally {
    material.fill(0);
  }
}

export async function unlockKey(id, { salt, wrapped }, passphrase, prepare) {
  if (prepare) {
    const material = await openVaultMaterial(id, { salt, wrapped }, passphrase);
    try {
      const key = await importVaultKey(material);
      await prepare(key, material, id);
      return key;
    } finally { material.fill(0); }
  }
  const wrapKey = await derive(passphrase, bytes(salt), "unwrapKey");
  return crypto.subtle.unwrapKey("raw", bytes(wrapped.data), wrapKey,
    cipher(bytes(wrapped.iv), associatedData(id, "key")), "AES-GCM", false, ["encrypt", "decrypt"]);
}


const rotationAlgorithm = { name: "ECDSA", namedCurve: "P-256" };
const rotationSignerData = (id, { x, y }) => associatedData(id, "rotation-signer", x, y);

export async function enrollVaultRotation(key, id) {
  const { privateKey, publicKey } = await crypto.subtle.generateKey(rotationAlgorithm, true, ["sign", "verify"]);
  const { x, y } = await crypto.subtle.exportKey("jwk", publicKey);
  const raw = new Uint8Array(await crypto.subtle.exportKey("pkcs8", privateKey));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  try {
    const data = await crypto.subtle.encrypt(cipher(iv, rotationSignerData(id, { x, y })), key, raw);
    return { x, y, signer: { iv: encoded(iv), data: encoded(data) } };
  } finally {
    raw.fill(0);
  }
}

export async function openRotationSigner(key, id, rotation) {
  const { iv, data } = rotation.signer;
  const raw = new Uint8Array(await crypto.subtle.decrypt(
    cipher(bytes(iv), rotationSignerData(id, rotation)), key, bytes(data)));
  try {
    return await crypto.subtle.importKey("pkcs8", raw, rotationAlgorithm, false, ["sign"]);
  } finally {
    raw.fill(0);
  }
}

export async function openVaultMaterial(id, { salt, wrapped }, passphrase) {
  const unwrap = await derive(passphrase, bytes(salt), "decrypt");
  return new Uint8Array(await crypto.subtle.decrypt(
    cipher(bytes(wrapped.iv), associatedData(id, "key")), unwrap, bytes(wrapped.data)));
}

export async function signVaultPayload(signer, payload) {
  const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, signer, text.encode(JSON.stringify(payload)));
  return encoded(signature);
}

export async function prepareVaultRotation(id, stored, currentPassphrase, nextPassphrase) {
  const { rotation } = stored;
  const raw = await openVaultMaterial(id, stored, currentPassphrase);
  try {
    const signer = await openRotationSigner(await importVaultKey(raw), id, rotation);
    const next = await wrapVaultKey(id, nextPassphrase, raw);
    const signature = await signVaultPayload(signer, [
      "openpass-vault-key-rotation-v1", id, rotation.generation, next.salt, next.wrapped.iv, next.wrapped.data,
    ]);
    return { expectedGeneration: rotation.generation, ...next, signature };
  } finally {
    raw.fill(0);
  }
}

const vaultMaterialBytes = 32;
const recoveryCodePrefix = "OP1-";
const recoveryCapsuleData = (id, { x, y }) => associatedData(id, "recovery-capsule", x, y);

// A short label for comparing saved copies. Only the random public verifier
// contributes to it. It never authorizes recovery or replaces the code.
export async function recoveryKitId({ x, y }) {
  const digest = await crypto.subtle.digest("SHA-256", text.encode("openpass-kit-id-v1:" + x + ":" + y));
  const hex = Array.from(new Uint8Array(digest, 0, 8), byte => byte.toString(16).padStart(2, "0")).join("");
  return hex.toUpperCase().match(/.{4}/g).join("-");
}

async function generateRecoveryKit(id, material) {
  const { privateKey, publicKey } = await crypto.subtle.generateKey(rotationAlgorithm, true, ["sign", "verify"]);
  const { x, y } = await crypto.subtle.exportKey("jwk", publicKey);
  const signer = new Uint8Array(await crypto.subtle.exportKey("pkcs8", privateKey));
  const secret = crypto.getRandomValues(new Uint8Array(32));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const contents = new Uint8Array(vaultMaterialBytes + signer.byteLength);
  try {
    contents.set(material);
    contents.set(signer, vaultMaterialBytes);
    const wrapKey = await crypto.subtle.importKey("raw", secret, "AES-GCM", false, ["encrypt"]);
    const data = await crypto.subtle.encrypt(cipher(iv, recoveryCapsuleData(id, { x, y })), wrapKey, contents);
    return { code: recoveryCodePrefix + encoded(secret), kit: { x, y, capsule: { iv: encoded(iv), data: encoded(data) } } };
  } finally {
    contents.fill(0);
    signer.fill(0);
    secret.fill(0);
  }
}

export async function prepareRecoveryKit(id, stored, passphrase) {
  const material = await openVaultMaterial(id, stored, passphrase);
  return prepareKitFromMaterial(id, stored, material);
}

// Consume the freshly opened material. A phone signature is valid only for
// this renewal and cannot be submitted to the passphrase-only endpoint.
export async function prepareKitFromMaterial(id, { rotation }, material, renewal) {
  try {
    const signer = await openRotationSigner(await importVaultKey(material), id, rotation);
    const { code, kit } = await generateRecoveryKit(id, material);
    const signature = await signVaultPayload(signer, [
      "openpass-vault-recovery-enroll-v1", id, rotation.generation, kit.x, kit.y, kit.capsule.iv, kit.capsule.data,
      ...(renewal ? ["renew-phone-v1", renewal] : []),
    ]);
    return { code, request: { vault: id, expectedGeneration: rotation.generation, kit, signature } };
  } finally {
    material.fill(0);
  }
}

export function sealSavedKitActivation(key, request, expires) {
  return seal(key, { request, expires },
    associatedData(request.vault, request.expectedGeneration, "saved-kit-activation"));
}

export function openSavedKitActivation(key, vault, sealed) {
  return unseal(key, sealed, associatedData(vault.id, vault.key.rotation.generation, "saved-kit-activation"));
}

export async function prepareRecoveryKitRetirement(id, { rotation }, key) {
  const signer = await openRotationSigner(key, id, rotation);
  const signature = await signVaultPayload(signer, ["openpass-vault-recovery-retire-v1", id, rotation.generation]);
  return { vault: id, expectedGeneration: rotation.generation, kit: null, signature };
}

async function openRecoveryCapsule(id, recovery, code) {
  const normalized = code.trim();
  if (!/^OP1-[A-Za-z0-9_-]{43}$/.test(normalized)) throw new Error("Invalid recovery code");
  const codeBytes = bytes(normalized.slice(recoveryCodePrefix.length));
  try {
    if (recoveryCodePrefix + encoded(codeBytes) !== normalized) throw new Error("Invalid recovery code");
    const wrapKey = await crypto.subtle.importKey("raw", codeBytes, "AES-GCM", false, ["decrypt"]);
    return new Uint8Array(await crypto.subtle.decrypt(
      cipher(bytes(recovery.capsule.iv), recoveryCapsuleData(id, recovery)), wrapKey, bytes(recovery.capsule.data)));
  } finally {
    codeBytes.fill(0);
  }
}

export async function prepareVaultRecovery(id, { rotation, recovery }, code, nextPassphrase, approval) {
  const contents = await openRecoveryCapsule(id, recovery, code);
  try {
    const material = contents.subarray(0, vaultMaterialBytes);
    const vaultSigner = await openRotationSigner(await importVaultKey(material), id, rotation);
    const kitSigner = await crypto.subtle.importKey("pkcs8", contents.subarray(vaultMaterialBytes),
      rotationAlgorithm, false, ["sign"]);
    const next = await wrapVaultKey(id, nextPassphrase, material);
    const payload = ["openpass-vault-recovery-complete-v1", id, rotation.generation, next.salt, next.wrapped.iv, next.wrapped.data];
    if (approval !== undefined) payload.push(approval);
    const [kitSignature, vaultSignature] = await Promise.all([
      signVaultPayload(kitSigner, payload), signVaultPayload(vaultSigner, payload),
    ]);
    return { vault: id, expectedGeneration: rotation.generation, ...next, kitSignature, vaultSignature,
      ...(approval !== undefined && { approval }) };
  } finally {
    contents.fill(0);
  }
}

async function seal(key, value, bind) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const raw = text.encode(JSON.stringify(value));
  try {
    return { iv: encoded(iv), data: encoded(await crypto.subtle.encrypt(cipher(iv, bind), key, raw)) };
  } finally {
    raw.fill(0);
  }
}

const iphoneAutoFillFormat = "openpass-ios-password-autofill-v1";

export async function createIPhoneAutoFillCopy(passphrase, { origin, username, password }) {
  if (passphrase.length < 16 || passphrase.length > 256) throw new Error("Invalid transfer passphrase");
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await derive(passphrase, salt, "encrypt");
  const issuedAt = Date.now();
  return {
    format: iphoneAutoFillFormat,
    salt: encoded(salt),
    ...await seal(key, { origin, username, password, issuedAt, expiresAt: issuedAt + 3_600_000 },
      text.encode(iphoneAutoFillFormat)),
  };
}

const androidAutoFillFormat = "openpass-android-password-autofill-v1";

export function isAndroidAutoFillTarget(packageName, signerSha256) {
  return typeof packageName === "string" && packageName.length <= 255 && packageName.trim() === packageName &&
    /^[a-zA-Z]\w*(?:\.[a-zA-Z]\w*)+$/u.test(packageName) &&
    typeof signerSha256 === "string" && signerSha256.length === 64 && /^[0-9a-f]+$/u.test(signerSha256);
}

export async function createAndroidAutoFillCopy(passphrase, { packageName, signerSha256, revision, username, password }) {
  if (passphrase.length < 16 || passphrase.length > 256 || !isAndroidAutoFillTarget(packageName, signerSha256) ||
      !Number.isSafeInteger(revision) || revision < 1 ||
      typeof username !== "string" || username.length > 240 ||
      typeof password !== "string" || !password || password.length > 400) {
    throw new Error("Invalid Android password transfer");
  }

  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await derive(passphrase, salt, "encrypt");
  const issuedAt = Date.now();
  return {
    format: androidAutoFillFormat,
    salt: encoded(salt),
    ...await seal(key, { packageName, signerSha256, revision, username, password, issuedAt, expiresAt: issuedAt + 3_600_000 },
      text.encode([androidAutoFillFormat, packageName, signerSha256].join("\n"))),
  };
}

async function unseal(key, sealed, bind) {
  const raw = new Uint8Array(await crypto.subtle.decrypt(cipher(bytes(sealed.iv), bind), key, bytes(sealed.data)));
  try {
    return JSON.parse(decode.decode(raw));
  } finally {
    raw.fill(0);
  }
}

const upgradePendingFormat = "openpass-upgrade-pending-v1";
const upgradePendingStages = new Set(["prepared", "challenge-pending", "submitted-unverified", "verified"]);

function exactUpgradeOrigin(value) {
  try {
    const url = new URL(value);
    return url.protocol === "https:" && url.origin === value && !url.username && !url.password;
  } catch {
    return false;
  }
}

function validUpgradePending(vaultId, itemId, pending) {
  const target = pending?.target;
  return typeof vaultId === "string" && Boolean(vaultId) &&
    typeof itemId === "string" && Boolean(itemId) &&
    pending?.format === upgradePendingFormat && target?.id === itemId &&
    Number.isSafeInteger(target.version) && target.version > 0 &&
    typeof target.account === "string" && Boolean(target.account.trim()) &&
    typeof target.origin === "string" && exactUpgradeOrigin(target.origin) &&
    typeof target.adapterId === "string" && Boolean(target.adapterId) &&
    typeof target.adapterVersion === "string" && Boolean(target.adapterVersion) &&
    upgradePendingStages.has(pending.stage) &&
    typeof pending.previousPassword === "string" && pending.previousPassword.length > 0 &&
    pending.previousPassword.length <= 400 &&
    typeof pending.candidatePassword === "string" && pending.candidatePassword.length >= 16 &&
    pending.candidatePassword.length <= 400 &&
    pending.previousPassword !== pending.candidatePassword;
}

// The caller persists only this sealed value, before contacting the site.
// Account, origin, passwords and state are authenticated ciphertext.
export function sealUpgradePending(key, vaultId, target, { previousPassword, candidatePassword, stage = "prepared" }) {
  const pending = { format: upgradePendingFormat, target, previousPassword, candidatePassword, stage };
  if (!validUpgradePending(vaultId, target?.id, pending)) throw new TypeError("Invalid pending upgrade");
  return seal(key, pending, associatedData(vaultId, target.id, upgradePendingFormat));
}

export async function openUpgradePending(key, vaultId, itemId, sealed) {
  const pending = await unseal(key, sealed, associatedData(vaultId, itemId, upgradePendingFormat));
  if (!validUpgradePending(vaultId, itemId, pending)) throw new TypeError("Invalid pending upgrade");
  return pending;
}

export async function rekeyUpgradePending(key, replacement, vaultId, itemId, sealed) {
  const { target, previousPassword, candidatePassword, stage } =
    await openUpgradePending(key, vaultId, itemId, sealed);
  return sealUpgradePending(replacement, vaultId, target, { previousPassword, candidatePassword, stage });
}

export function sealWalletPasskey(key, vault, item, reference) {
  return seal(key, reference, associatedData(vault, item, "wallet-passkey-preview"));
}

export function openWalletPasskey(key, vault, item, sealed) {
  return unseal(key, sealed, associatedData(vault, item, "wallet-passkey-preview"));
}

export async function sealLogin(key, vault, item, version, { title, username, website, password }) {
  const summary = await seal(key, { title, username, website }, associatedData(vault, item, version, "login-summary"));
  const secret = await seal(key, { password }, associatedData(vault, item, version, "login-secret"));
  return { summary, secret };
}

export function openSummary(key, vault, item, { version, envelope }) {
  return unseal(key, envelope.summary, associatedData(vault, item, version, "login-summary"));
}

export async function openPassword(key, vault, item, { version, envelope }) {
  const { password } = await unseal(key, envelope.secret, associatedData(vault, item, version, "login-secret"));
  return password;
}


function definition(type) {
  if (typeof type !== "string" || !Object.hasOwn(itemTypes, type)) throw new TypeError("Unknown item type");
  return itemTypes[type];
}

function checkFields(values, fields) {
  if (!values || typeof values !== "object") throw new TypeError("Invalid item fields");
  let count = 0;
  for (const { name, limit, required, control, pattern, optional, validate } of fields) {
    const present = Object.hasOwn(values, name);
    if (!present && optional) continue;
    const value = values[name];
    if (!present || typeof value !== "string" || value.length > limit ||
        (required && !value) || (pattern && value && !pattern.test(value)) ||
        (value && control === "date" && !/^\d{4}-\d{2}-\d{2}$/.test(value)) || (value && validate && !validate(value))) {
      throw new TypeError("Invalid item field");
    }
    count++;
  }
  if (Object.keys(values).length !== count) throw new TypeError("Invalid item fields");
}

function checkSummary({ type, title, tags = [], favorite = false, ...visible }) {
  if (typeof title !== "string" || !title.trim() || title.length > 120) throw new TypeError("Invalid item title");
  checkOrganization(tags, favorite);
  checkFields(visible, definition(type).visible);
}

function checkTotpLink(secret) {
  const fields = ["linkedLoginId", "linkedAccount", "linkedOrigin"];
  const present = fields.filter(name => Object.hasOwn(secret, name));
  if (!present.length) return;
  if (present.length !== fields.length || !secret.linkedLoginId ||
      !secret.linkedAccount?.trim()) throw new TypeError("Incomplete one-time-code login link");
  let origin;
  try { origin = new URL(secret.linkedOrigin); }
  catch { throw new TypeError("Invalid one-time-code login origin"); }
  if (origin.protocol !== "https:" || origin.origin !== secret.linkedOrigin ||
      origin.username || origin.password) throw new TypeError("Invalid one-time-code login origin");
}

export function validateItemRecord({ summary, secret }) {
  checkSummary(summary);
  checkFields(secret, definition(summary.type).protected);
  if (summary.type === "one-time-code") {
    validateTotpSetup(secret);
    checkTotpLink(secret);
  }
}

export async function sealItem(key, vault, item, version, { summary, secret }) {
  validateItemRecord({ summary, secret });
  if (summary.type === "login" && !summary.tags?.length && !summary.favorite && !summary.passwordExpiresOn) {
    return sealLogin(key, vault, item, version, { ...summary, ...secret });
  }
  return {
    // The established summary label keeps the category inside the ciphertext.
    summary: await seal(key, summary, associatedData(vault, item, version, "login-summary")),
    secret: await seal(key, secret, associatedData(vault, item, version, summary.type + "-secret")),
  };
}

export async function openItemSummary(key, vault, item, revision) {
  const summary = await openSummary(key, vault, item, revision);
  // Login summaries saved before typed items have no category field.
  const typed = Object.hasOwn(summary, "type") ? summary : { ...summary, type: "login" };
  checkSummary(typed);
  return typed;
}

export async function openItemSecret(key, vault, item, { version, envelope }, type) {
  const fields = definition(type).protected;
  const secret = await unseal(key, envelope.secret, associatedData(vault, item, version, type + "-secret"));
  checkFields(secret, fields);
  if (type === "one-time-code") checkTotpLink(secret);
  return secret;
}

async function reencrypt(key, replacement, { iv, data }, bind) {
  const raw = new Uint8Array(await crypto.subtle.decrypt(cipher(bytes(iv), bind), key, bytes(data)));
  const nextIv = crypto.getRandomValues(new Uint8Array(12));
  try {
    const ciphertext = await crypto.subtle.encrypt(cipher(nextIv, bind), replacement, raw);
    return { iv: encoded(nextIv), data: encoded(ciphertext) };
  } finally {
    raw.fill(0);
  }
}

export async function rekeyItem(key, replacement, vault, item, version, envelope) {
  const { type } = await openItemSummary(key, vault, item, { version, envelope });
  return {
    summary: await reencrypt(key, replacement, envelope.summary, associatedData(vault, item, version, "login-summary")),
    secret: await reencrypt(key, replacement, envelope.secret, associatedData(vault, item, version, type + "-secret")),
  };
}

export function rekeyAttachment(key, replacement, vault, item, version, sealed) {
  return reencrypt(key, replacement, sealed, associatedData(vault, item, version, "item-attachment"));
}

export function rekeyCollections(key, replacement, vault, version, sealed) {
  return reencrypt(key, replacement, sealed, associatedData(vault, version, "collections"));
}

export function rekeyMigrationReceipt(key, replacement, vault, item, sealed) {
  return reencrypt(key, replacement, sealed, associatedData(vault, item, "migration-receipt"));
}


function checkSharedLogin(record) {
  if (typeof record?.title !== "string" || !record.title.trim() || record.title.length > 120) {
    throw new TypeError("Invalid shared login");
  }
  const { title: omitted, password, ...visible } = record;
  const type = definition("login");
  checkFields(visible, type.visible.filter(field => field.name === "username" || field.name === "website"));
  checkFields({ password }, type.protected);
}

export async function sealItemLink(id, record) {
  checkSharedLogin(record);
  const material = crypto.getRandomValues(new Uint8Array(32));
  try {
    const key = await importVaultKey(material);
    return { code: encoded(material), sealed: await seal(key, record, associatedData("item-link", id)) };
  } finally {
    material.fill(0);
  }
}

export async function openItemLink(id, code, sealed) {
  const material = bytes(code);
  try {
    if (material.length !== 32 || encoded(material) !== code) throw new TypeError("Invalid item link key");
    const key = await importVaultKey(material);
    const record = await unseal(key, sealed, associatedData("item-link", id));
    checkSharedLogin(record);
    return record;
  } finally {
    material.fill(0);
  }
}

export function sealMigrationReceipt(key, vault, item, fingerprint) {
  return seal(key, fingerprint, associatedData(vault, item, "migration-receipt"));
}

export async function openMigrationReceipt(key, vault, { id, sealed }) {
  const fingerprint = await unseal(key, sealed, associatedData(vault, id, "migration-receipt"));
  if (typeof fingerprint !== "string" || !/^[a-f0-9]{64}$/.test(fingerprint)) throw new TypeError("Invalid migration receipt");
  return fingerprint;
}

export function sealCollections(key, vault, version, collections) {
  checkCollections(collections);
  return seal(key, collections, associatedData(vault, version, "collections"));
}

export async function openCollections(key, vault, { version, sealed }) {
  const collections = await unseal(key, sealed, associatedData(vault, version, "collections"));
  checkCollections(collections);
  return collections;
}

export const attachmentFileLimit = 1024 * 1024;
const filenameByteLimit = 255;
const filenameHeaderSize = 2;

export class AttachmentError extends Error {}

function checkedFilename(name) {
  const filename = text.encode(name);
  if (!name.trim() || name === "." || name === ".." || filename.length > filenameByteLimit ||
      /[\/\\:<>|?*"\p{Cc}\p{Bidi_Control}]/u.test(name)) {
    throw new AttachmentError("Choose a file with a valid filename of up to 255 UTF-8 bytes.");
  }
  return filename;
}

export async function sealAttachment(key, vault, item, version, { name, data }) {
  if (data.byteLength > attachmentFileLimit) throw new AttachmentError("Choose a file up to 1 MiB.");
  const filename = checkedFilename(name);
  const raw = new Uint8Array(filenameHeaderSize + filename.length + data.byteLength);
  new DataView(raw.buffer).setUint16(0, filename.length);
  raw.set(filename, filenameHeaderSize);
  raw.set(data, filenameHeaderSize + filename.length);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  try {
    const bind = associatedData(vault, item, version, "item-attachment");
    return { iv: encoded(iv), data: encoded(await crypto.subtle.encrypt(cipher(iv, bind), key, raw)) };
  } finally {
    raw.fill(0);
  }
}

export async function openAttachment(key, vault, item, version, sealed) {
  const bind = associatedData(vault, item, version, "item-attachment");
  const raw = new Uint8Array(await crypto.subtle.decrypt(cipher(bytes(sealed.iv), bind), key, bytes(sealed.data)));
  try {
    if (raw.length < filenameHeaderSize) throw new AttachmentError("Invalid attachment data.");
    const filenameLength = new DataView(raw.buffer).getUint16(0);
    const start = filenameHeaderSize + filenameLength;
    if (filenameLength < 1 || start > raw.length || raw.length - start > attachmentFileLimit) {
      throw new AttachmentError("Invalid attachment data.");
    }
    const name = decode.decode(raw.subarray(filenameHeaderSize, start));
    checkedFilename(name);
    return { name, data: raw.slice(start) };
  } finally {
    raw.fill(0);
  }
}
