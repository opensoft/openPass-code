import { createCipheriv, createDecipheriv, randomBytes, scryptSync } from "node:crypto";
import { exact, record } from "../config/protected-file.ts";

const magic = Buffer.from("openpass-developer-environment-v1\n");
const saltLength = 16;
const nonceLength = 12;
const tagLength = 16;
const headerLength = magic.length + saltLength + nonceLength;
export const maxEntries = 16;
export const inputLimit = 48 * 1024;
const envelopeLimit = headerLength + inputLimit + tagLength;
const utf8 = new TextDecoder("utf-8", { fatal: true });

export class EnvironmentError extends Error {}

export function environmentName(value: string) {
  return /^[a-z][a-z0-9-]{0,47}$/.test(value);
}

export function decodeInput(bytes: Buffer) {
  try {
    return utf8.decode(bytes);
  } finally {
    bytes.fill(0);
  }
}

function validatePayload(value: unknown) {
  const payload = record(value);
  exact(payload, ["environment", "secrets"]);
  const { environment } = payload;
  if (typeof environment !== "string" || !environmentName(environment)) throw new EnvironmentError("Invalid environment name.");
  const secrets = Object.entries(record(payload.secrets));
  if (!secrets.length || secrets.length > maxEntries) throw new EnvironmentError("Invalid number of environment secrets.");
  const checked = new Map<string, string>();
  for (const [name, secret] of secrets) {
    if (!environmentName(name) || typeof secret !== "string" || !secret.length || !secret.isWellFormed() || secret.includes("\0") ||
        Buffer.byteLength(secret) > 8192) throw new EnvironmentError("Invalid environment secret.");
    checked.set(name, secret);
  }
  return { environment, secrets: checked };
}

function deriveKey(passphrase: string, salt: Buffer) {
  if (passphrase.length < 16 || !passphrase.isWellFormed() || Buffer.byteLength(passphrase) > 1024) {
    throw new EnvironmentError("Use a passphrase of at least 16 characters and at most 1024 UTF-8 bytes.");
  }
  return scryptSync(passphrase, salt, 32, { N: 32768, r: 8, p: 3, maxmem: 64 * 1024 * 1024 });
}

export function sealEnvironment(environment: string, input: unknown) {
  const body = record(input);
  exact(body, ["passphrase", "secrets"]);
  if (typeof body.passphrase !== "string") throw new EnvironmentError("A passphrase is required.");
  const { secrets } = validatePayload({ environment, secrets: body.secrets });
  const plaintext = Buffer.from(JSON.stringify({ environment, secrets: Object.fromEntries(secrets) }));
  const salt = randomBytes(saltLength);
  const nonce = randomBytes(nonceLength);
  try {
    if (plaintext.length > inputLimit) throw new EnvironmentError("The environment exceeds the size limit.");
    const key = deriveKey(body.passphrase, salt);
    try {
      const header = Buffer.concat([magic, salt, nonce]);
      const cipher = createCipheriv("aes-256-gcm", key, nonce, { authTagLength: tagLength });
      cipher.setAAD(header);
      return Buffer.concat([header, cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
    } finally {
      key.fill(0);
    }
  } finally {
    plaintext.fill(0);
  }
}

export function openEnvironment(envelope: Buffer, passphrase: string) {
  if (envelope.length <= headerLength + tagLength || envelope.length > envelopeLimit ||
      !envelope.subarray(0, magic.length).equals(magic)) throw new EnvironmentError("Invalid encrypted environment.");
  const header = envelope.subarray(0, headerLength);
  const key = deriveKey(passphrase, header.subarray(magic.length, magic.length + saltLength));
  let plaintext;
  try {
    const nonce = header.subarray(-nonceLength);
    const decipher = createDecipheriv("aes-256-gcm", key, nonce, { authTagLength: tagLength });
    decipher.setAAD(header);
    decipher.setAuthTag(envelope.subarray(-tagLength));
    plaintext = decipher.update(envelope.subarray(headerLength, -tagLength));
    decipher.final();
    return validatePayload(JSON.parse(decodeInput(plaintext)));
  } catch {
    throw new EnvironmentError("Could not unlock the encrypted environment.");
  } finally {
    plaintext?.fill(0);
    key.fill(0);
  }
}

export function requestedSecrets(environment: string, assignments: string[]) {
  if (!assignments.length || assignments.length > maxEntries) throw new EnvironmentError("Invalid number of secret references.");
  const references = new Map<string, string>();
  for (const assignment of assignments) {
    const match = /^([A-Z][A-Z0-9_]{0,63})=openpass:\/\/([a-z][a-z0-9-]{0,47})\/([a-z][a-z0-9-]{0,47})$/.exec(assignment);
    if (!match || match[2] !== environment || references.has(match[1]!)) {
      throw new EnvironmentError("A secret reference is invalid, duplicated, or outside the selected environment.");
    }
    references.set(match[1]!, match[3]!);
  }
  return references;
}

export function resolveEnvironmentSecrets(
  opened: ReturnType<typeof openEnvironment>, environment: string, references: ReadonlyMap<string, string>,
) {
  if (opened.environment !== environment) throw new EnvironmentError("The encrypted file belongs to another environment.");
  const env: NodeJS.ProcessEnv = Object.create(null);
  for (const [variable, name] of references) {
    const value = opened.secrets.get(name);
    if (value === undefined) throw new EnvironmentError("A requested secret is unavailable.");
    env[variable] = value;
  }
  return env;
}
