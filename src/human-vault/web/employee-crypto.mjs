import { bytes, encoded } from "./crypto.mjs";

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
