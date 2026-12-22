import { importVaultKey, openRotationSigner, signVaultPayload } from "./crypto.mjs";

const text = new TextEncoder();
const encode = data => btoa(String.fromCharCode(...new Uint8Array(data)))
  .replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
const decode = data => Uint8Array.from(atob(data.replaceAll("-", "+").replaceAll("_", "/")), c => c.charCodeAt(0));
const json = value => text.encode(JSON.stringify(value));
const agreement = { name: "ECDH", namedCurve: "P-256" };
const signature = { name: "ECDSA", hash: "SHA-256" };

function binding(pair) {
  return [pair.scope, pair.id, pair.label, pair.signing, pair.agreement, pair.ticket, pair.expires];
}

export async function pairingCode(pair) {
  return encode(await crypto.subtle.digest("SHA-256", json(binding(pair)))).slice(0, 12);
}

function consent(pair, wrap) {
  return ["openpass-approve-v1", ...binding(pair), wrap.ephemeral, wrap.iv, wrap.data];
}

async function transport(pair, ephemeral, shared) {
  const secret = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
  const info = json(["openpass-device-envelope-v1", ...binding(pair), ephemeral]);
  return crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: decode(pair.ticket), info },
    secret, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

// The online Android client may authorize this phone while Personal is
// open. Keep only a session envelope, keyed by the exact non-exportable
// vault key. No passphrase, persistent storage or raw-key accessor.
const sessions = new WeakMap();

export async function preparePersonalUnlock(key, raw, id) {
  const wrapping = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  const params = { name: "AES-GCM", iv: crypto.getRandomValues(new Uint8Array(12)),
    additionalData: json(["openpass-local-approval-v1", id]) };
  const sealed = await crypto.subtle.encrypt(params, wrapping, raw);
  sessions.set(key, { id, wrapping, params, sealed });
}

export function clearPersonalUnlock(key) {
  sessions.delete(key);
}

export async function signPersonalApproval(vault, key, pair) {
  const session = sessions.get(key);
  if (!session || session.id !== vault.id) throw new Error("Personal is no longer open");
  const raw = new Uint8Array(await crypto.subtle.decrypt(session.params, session.wrapping, session.sealed));
  try {
    if (sessions.get(key) !== session) throw new Error("Personal locked");
    return await approveDevice(vault, key, raw, pair);
  } finally { raw.fill(0); }
}

export async function approveDevice(vault, key, raw, pair) {
  const signer = await openRotationSigner(key, vault.id, vault.key.rotation);
  // Require new evidence for this exact key, even with an empty personal vault.
  await openRotationSigner(await importVaultKey(raw), vault.id, vault.key.rotation);
  const peer = await crypto.subtle.importKey("raw", decode(pair.agreement), agreement, false, []);
  const ephemeral = await crypto.subtle.generateKey(agreement, false, ["deriveBits"]);
  const publicKey = encode(await crypto.subtle.exportKey("raw", ephemeral.publicKey));
  const secret = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: peer }, ephemeral.privateKey, 256));
  try {
    const wrapKey = await transport(pair, publicKey, secret);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const data = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: json(binding(pair)) }, wrapKey, raw);
    const wrap = { ephemeral: publicKey, iv: encode(iv), data: encode(data) };
    return { ticket: pair.ticket, ...wrap, signature: await signVaultPayload(signer, consent(pair, wrap)) };
  } finally { secret.fill(0); }
}

export async function signRemoval(vault, key, { ticket, nonce }) {
  const signer = await openRotationSigner(key, vault.id, vault.key.rotation);
  return { ticket, signature: await signVaultPayload(signer, ["openpass-remove-v1", nonce]) };
}

export async function confirmAgreement(shared, nonce) {
  const material = decode(shared);
  try {
    const mac = await crypto.subtle.importKey("raw", material, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    return encode(await crypto.subtle.sign("HMAC", mac, text.encode(nonce)));
  } finally { material.fill(0); }
}

export async function openDevice(vault, local, shared, { pair, wrap, signature: proof }) {
  if (local.id !== pair.id || local.scope !== pair.scope || local.signing !== pair.signing ||
      local.agreement !== pair.agreement) throw new Error("Wrong device");
  const { x, y } = vault.key.rotation;
  const verifier = await crypto.subtle.importKey("jwk", { kty: "EC", crv: "P-256", x, y },
    { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  if (!await crypto.subtle.verify(signature, verifier, decode(proof), json(consent(pair, wrap)))) {
    throw new Error("Approval did not match");
  }
  const material = decode(shared);
  try {
    const wrapKey = await transport(pair, wrap.ephemeral, material);
    const raw = new Uint8Array(await crypto.subtle.decrypt({
      name: "AES-GCM", iv: decode(wrap.iv), additionalData: json(binding(pair)),
    }, wrapKey, decode(wrap.data)));
    try {
      const key = await importVaultKey(raw);
      await openRotationSigner(key, vault.id, vault.key.rotation);
      return { key, raw };
    } catch (error) {
      raw.fill(0);
      throw error;
    }
  } finally { material.fill(0); }
}
